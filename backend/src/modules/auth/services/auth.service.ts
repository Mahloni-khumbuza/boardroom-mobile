import { BadRequestException, Injectable, Logger, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import * as bcrypt from 'bcrypt';
import * as crypto from 'crypto';
import { AuditLogsService } from '../../audit-logs/services/audit-logs.service';
import { MailQueueService } from '../../mail/services/mail-queue.service';
import { UsersService } from '../../users/services/users.service';
import { User } from '../../users/entities/user.entity';
import { LoginDto } from '../dto/login.dto';
import { LoginResponseDto } from '../dto/login-response.dto';
import { RegisterDto } from '../dto/register.dto';

export interface JwtPayload {
  sub: string;
  email: string;
  role: string | null;
  permissions: string[];
}

@Injectable()
export class AuthService {
  private readonly logger = new Logger(AuthService.name);

  constructor(
    private readonly usersService: UsersService,
    private readonly jwtService: JwtService,
    private readonly configService: ConfigService,
    private readonly auditLogs: AuditLogsService,
    private readonly mailQueue: MailQueueService,
  ) {}

  async register(dto: RegisterDto): Promise<LoginResponseDto> {
    const created = await this.usersService.createEmployee(dto);
    const user = await this.usersService.findByEmail(created.email);
    if (!user) throw new UnauthorizedException('Registration failed');
    await this.auditLogs.record({
      action: 'auth.register',
      entity: 'user',
      entityId: user.id,
      actorId: user.id,
      metadata: { email: user.email },
    });
    return this.issueToken(user);
  }

  async login(dto: LoginDto): Promise<LoginResponseDto> {
    try {
      const user = await this.usersService.findByEmail(dto.email);
      if (!user || !user.isActive) {
        throw new UnauthorizedException('Invalid email or password');
      }

      const passwordMatches = await bcrypt.compare(dto.password, user.passwordHash);
      if (!passwordMatches) {
        throw new UnauthorizedException('Invalid email or password');
      }

      await this.auditLogs.record({
        action: 'auth.login',
        entity: 'user',
        entityId: user.id,
        actorId: user.id,
        metadata: { email: user.email, role: user.role?.name ?? null },
      });

      return this.issueToken(user);
    } catch (error) {
      this.logger.error(`Login failed for ${dto.email}`, error);
      throw error;
    }
  }

  async forgotPassword(email: string): Promise<void> {
    const user = await this.usersService.findByEmail(email);
    if (!user || !user.isActive) return; // silently ignore — don't leak whether email exists

    const token  = crypto.randomBytes(32).toString('hex');
    const expiry = new Date(Date.now() + 60 * 60 * 1000); // 1 hour
    await this.usersService.setPasswordResetToken(user.id, token, expiry);

    const appUrl = this.configService.get<string>('APP_URL', 'http://localhost:3002');
    const resetLink = `${appUrl}/reset-password?token=${token}`;

    await this.mailQueue.enqueue({
      to: user.email,
      subject: 'Reset your password',
      html: `
        <h2>Password Reset</h2>
        <p>Hi ${user.firstName},</p>
        <p>Click the link below to reset your password. This link expires in 1 hour.</p>
        <p><a href="${resetLink}">${resetLink}</a></p>
        <p>If you did not request a password reset, ignore this email.</p>
      `,
    });

    await this.auditLogs.record({
      action: 'auth.forgot_password',
      entity: 'user',
      entityId: user.id,
      actorId: user.id,
      metadata: { email: user.email },
    });
  }

  async resetPassword(token: string, newPassword: string): Promise<void> {
    const user = await this.usersService.findByPasswordResetToken(token);
    if (!user || !user.passwordResetExpiry) {
      throw new BadRequestException('Invalid or expired reset token');
    }
    if (user.passwordResetExpiry < new Date()) {
      throw new BadRequestException('Reset token has expired');
    }

    await this.usersService.resetPassword(user.id, newPassword);

    await this.auditLogs.record({
      action: 'auth.reset_password',
      entity: 'user',
      entityId: user.id,
      actorId: user.id,
      metadata: { email: user.email },
    });
  }

  private issueToken(user: User): LoginResponseDto {
    const permissions = (user.role?.permissions ?? []).map((permission) => permission.name);
    const payload: JwtPayload = {
      sub: user.id,
      email: user.email,
      role: user.role?.name ?? null,
      permissions,
    };

    const accessToken = this.jwtService.sign(payload);
    const expiresIn = this.configService.get<string>('JWT_EXPIRES_IN', '1d');

    return {
      accessToken,
      expiresIn,
      user: {
        id: user.id,
        email: user.email,
        firstName: user.firstName,
        lastName: user.lastName,
        role: user.role?.name ?? null,
        permissions,
      },
    };
  }
}
