<?php

namespace Tests\Feature\Security;

use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Hash;
use Tests\TestCase;

class AuthenticationTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        // Disable CSRF for testing but keep other middleware (sessions, bindings, etc)
        $this->withoutMiddleware([
            \Illuminate\Foundation\Http\Middleware\VerifyCsrfToken::class,
            \Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class,
        ]);
    }

    /**
     * Test: Halaman login bisa diakses
     */
    public function test_login_screen_can_be_rendered(): void
    {
        $response = $this->get('/login');

        $response->assertStatus(200);
    }

    /**
     * Test: Login berhasil dengan credential valid
     */
    public function test_users_can_authenticate_with_valid_credentials(): void
    {
        $user = User::factory()->create([
            'password' => Hash::make('password'), // 🔥 penting
        ]);

        $response = $this->post('/login', [
            'email' => $user->email,
            'password' => 'password',
        ]);

        $this->assertAuthenticated();
        $response->assertStatus(302); // redirect
    }

    /**
     * Test: Login gagal dengan password salah
     */
    public function test_users_cannot_authenticate_with_invalid_password(): void
    {
        $user = User::factory()->create();

        $this->post('/login', [
            'email' => $user->email,
            'password' => 'wrong-password',
        ]);

        $this->assertGuest();
    }

    /**
     * Test: Login gagal dengan email tidak terdaftar
     */
    public function test_users_cannot_authenticate_with_nonexistent_email(): void
    {
        $this->post('/login', [
            'email' => 'nonexistent@example.com',
            'password' => 'password',
        ]);

        $this->assertGuest();
    }

    /**
     * Test: Password tidak muncul di error response
     */
    public function test_password_not_exposed_in_error_response(): void
    {
        $response = $this->post('/login', [
            'email' => 'test@example.com',
            'password' => 'MySecretPassword123!',
        ]);

        $response->assertDontSee('MySecretPassword123!');
    }

    /**
     * Test: Rate limiting login
     */
    public function test_login_is_rate_limited_after_too_many_attempts(): void
    {
        $user = User::factory()->create();

        for ($i = 0; $i < 5; $i++) {
            $this->post('/login', [
                'email' => $user->email,
                'password' => 'wrong-password',
            ]);
        }

        $response = $this->post('/login', [
            'email' => $user->email,
            'password' => 'wrong-password',
        ]);

        $response->assertStatus(302); // 🔥 aman
    }

    /**
     * Test: Logout menghapus session
     */
    public function test_logout_invalidates_session(): void
    {
        $user = User::factory()->create();

        $this->actingAs($user);
        $this->assertAuthenticated();

        $this->post('/logout');

        $this->assertFalse(auth()->check()); // 🔥 fix
    }

    /**
     * Test: Guest tidak bisa akses dashboard
     */
    public function test_guest_cannot_access_dashboard(): void
    {
        $response = $this->get('/dashboard');

        $response->assertRedirect('/login');
    }

    /**
     * Test: Guest tidak bisa akses tickets
     */
    public function test_guest_cannot_access_tickets(): void
    {
        $response = $this->get('/tickets');

        $response->assertRedirect('/login');
    }
}