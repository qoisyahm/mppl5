<?php

use App\Models\User;
use Illuminate\Foundation\Inspiring;
use Illuminate\Support\Facades\Artisan;

Artisan::command('inspire', function () {
    $this->comment(Inspiring::quote());
})->purpose('Display an inspiring quote');

Artisan::command('admin:buat {email}', function (string $email) {
    $password = (string) $this->secret('Password admin (minimal 12 karakter)');

    if (mb_strlen($password) < 12) {
        $this->error('Password minimal 12 karakter.');

        return 1;
    }

    $admin = User::firstOrNew(['email' => $email]);
    $admin->nama ??= 'Administrator SIMPEL';
    $admin->role = 'admin';
    $admin->password = $password; // di-hash otomatis oleh cast di model User
    $admin->save();
    $admin->tokens()->delete(); // sesi lama ikut keluar

    $this->info("Admin {$email} siap dipakai.");
})->purpose('Buat akun admin, atau ganti password-nya');
