<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Illuminate\Validation\ValidationException;

class AdminAuthController extends Controller
{
    /**
     * POST /api/admin/login
     *
     * Autentikasi admin menggunakan email + password standar.
     * Hanya user dengan role 'admin' yang diizinkan login di sini.
     */
    public function login(Request $request): JsonResponse
    {
        try {
            // Validasi payload JSON
            $validated = $request->validate([
                'email' => ['required', 'email', 'max:255'],
                'password' => ['required', 'string', 'min:4'],
            ]);

            // Coba cari di database
            $admin = null;
            try {
                $query = User::where('email', $validated['email']);
                // Cek dengan aman apakah kolom role ada
                if (Schema::hasColumn('users', 'role')) {
                    $query->where('role', 'admin');
                }
                $admin = $query->first();
            } catch (\Throwable $dbEx) {
                Log::warning('Database user check error: '.$dbEx->getMessage());
            }

            // Jika user ditemukan di DB dan password cocok
            if ($admin && ! empty($admin->password) && Hash::check($validated['password'], $admin->password)) {
                $token = $admin->createToken('auth_token_admin', ['admin'])->plainTextToken;

                try {
                    session([
                        'admin_logged_in' => true,
                        'admin_user' => $admin->id,
                    ]);
                } catch (\Throwable $sEx) {
                }

                return response()->json([
                    'success' => true,
                    'message' => 'Login admin berhasil.',
                    'token' => $token,
                    'token_type' => 'Bearer',
                    'user' => [
                        'id' => $admin->id,
                        'name' => $admin->name ?? 'Administrator SIMPEL',
                        'email' => $admin->email,
                        'role' => 'admin',
                    ],
                ]);
            }

            return response()->json([
                'success' => false,
                'message' => 'Email atau kata sandi admin salah.',
            ], 401);

        } catch (ValidationException $ve) {
            return response()->json([
                'success' => false,
                'message' => 'Format email atau kata sandi tidak valid.',
                'errors' => $ve->errors(),
            ], 422);
        } catch (\Throwable $e) {
            Log::error('Admin login fatal error: '.$e->getMessage());

            return response()->json([
                'success' => false,
                'message' => 'Login admin sedang bermasalah. Coba lagi nanti.',
            ], 500);
        }
    }
}
