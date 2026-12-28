<?php

namespace Tests\Feature;

use App\Mail\SendOtpMail;
use App\Models\OtpCode;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Mail;
use Tests\TestCase;

class AuthSecurityTest extends TestCase
{
    use RefreshDatabase;

    public function test_otp_is_emailed_and_never_returned_in_the_response(): void
    {
        Mail::fake();

        $response = $this->postJson('/api/send-otp', ['email' => 'warga@example.com'])->assertOk();

        $code = OtpCode::where('email', 'warga@example.com')->value('otp_code');
        $response->assertJsonMissingPath('otp_code');
        $this->assertStringNotContainsString($code, $response->getContent());
        Mail::assertSent(SendOtpMail::class, fn ($mail) => $mail->hasTo('warga@example.com') && $mail->otpCode === $code);
    }

    public function test_failed_otp_email_is_reported(): void
    {
        Mail::shouldReceive('to')->andThrow(new \RuntimeException('smtp mati'));

        $this->postJson('/api/send-otp', ['email' => 'warga@example.com'])
            ->assertStatus(503)
            ->assertJson(['success' => false])
            ->assertJsonMissingPath('otp_code');
    }

    public function test_old_hardcoded_admin_credentials_are_rejected(): void
    {
        foreach (['admin@simpel.go.id', 'admin@sipelik.go.id'] as $email) {
            foreach (['admin123', 'rahasia123'] as $password) {
                $this->postJson('/api/admin/login', compact('email', 'password'))->assertUnauthorized();
            }
        }

        $this->assertDatabaseCount('users', 0);
    }

    public function test_admin_created_by_command_can_log_in(): void
    {
        $this->artisan('admin:buat', ['email' => 'admin@example.com'])
            ->expectsQuestion('Password admin (minimal 12 karakter)', 'kata-sandi-untuk-tes')
            ->assertSuccessful();

        $this->assertSame('admin', User::where('email', 'admin@example.com')->value('role'));
        $this->postJson('/api/admin/login', ['email' => 'admin@example.com', 'password' => 'kata-sandi-untuk-tes'])
            ->assertOk()
            ->assertJsonStructure(['token']);
        $this->postJson('/api/admin/login', ['email' => 'admin@example.com', 'password' => 'salah-total'])
            ->assertUnauthorized();
    }

    public function test_login_attempts_are_rate_limited(): void
    {
        for ($i = 0; $i < 10; $i++) {
            $this->postJson('/api/verify-otp', ['email' => 'warga@example.com', 'otp_code' => '000000'])->assertStatus(422);
        }

        $this->postJson('/api/verify-otp', ['email' => 'warga@example.com', 'otp_code' => '000000'])->assertStatus(429);
    }
}
