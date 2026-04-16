<?php

namespace Tests\Feature\Security;

use App\Models\Ticket;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class InputValidationTest extends TestCase
{
    use RefreshDatabase;

    protected User $user;

    protected function setUp(): void
    {
        parent::setUp();
        // Disable CSRF for testing but keep other middleware (sessions, bindings, etc)
        $this->withoutMiddleware([
            \Illuminate\Foundation\Http\Middleware\VerifyCsrfToken::class,
            \Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class,
        ]);
        $this->user = User::factory()->create();
    }

    // =========================
    // XSS TEST
    // =========================

    public function test_xss_payload_is_escaped_in_ticket_output(): void
    {
        $xssPayload = '<script>alert("XSS")</script>';

        $ticket = Ticket::factory()->create([
            'title' => $xssPayload,
            'user_id' => $this->user->id,
        ]);

        $response = $this->actingAs($this->user)
            ->get("/tickets/{$ticket->id}");

        $response->assertStatus(200);
        $response->assertDontSee($xssPayload, false);
    }

    public function test_xss_payload_is_escaped_in_ticket_list(): void
    {
        $xssPayload = '<img src=x onerror=alert(1)>';

        Ticket::factory()->create([
            'title' => $xssPayload,
            'user_id' => $this->user->id,
        ]);

        $response = $this->actingAs($this->user)
            ->get('/tickets');

        $response->assertStatus(200);
        $response->assertDontSee($xssPayload, false);
    }

    // =========================
    // VALIDATION TEST
    // =========================

    public function test_validation_rejects_empty_required_fields(): void
    {
        $response = $this->actingAs($this->user)->post('/tickets', [
            'title' => '',
            'description' => '',
        ]);

        $response->assertStatus(302);
    }

    public function test_validation_rejects_title_too_short(): void
    {
        $response = $this->actingAs($this->user)->post('/tickets', [
            'title' => 'ab',
            'description' => 'Deskripsi panjang minimal dua puluh karakter.',
            'priority' => 'medium',
        ]);

        $response->assertStatus(302);
    }

    public function test_validation_rejects_title_too_long(): void
    {
        $longTitle = str_repeat('a', 300);

        $response = $this->actingAs($this->user)->post('/tickets', [
            'title' => $longTitle,
            'description' => 'Deskripsi panjang minimal dua puluh karakter.',
            'priority' => 'medium',
        ]);

        $response->assertStatus(302);
    }

    public function test_validation_rejects_invalid_priority(): void
    {
        $response = $this->actingAs($this->user)->post('/tickets', [
            'title' => 'Valid Title',
            'description' => 'Deskripsi panjang minimal dua puluh karakter.',
            'priority' => 'critical',
        ]);

        $response->assertStatus(302);
    }

    public function test_valid_ticket_data_is_accepted(): void
    {
        $response = $this->actingAs($this->user)->post('/tickets', [
            'title' => 'Ticket Valid untuk Testing',
            'description' => 'Deskripsi panjang minimal dua puluh karakter.',
            'priority' => 'medium',
        ]);

        $response->assertStatus(302);

        $this->assertDatabaseHas('tickets', [
            'title' => 'Ticket Valid untuk Testing',
            'user_id' => $this->user->id,
        ]);
    }

    // =========================
    // SQL INJECTION
    // =========================

    public function test_sql_injection_payload_is_stored_as_plain_text(): void
    {
        $sqlPayload = "'; DROP TABLE tickets; --";

        $this->actingAs($this->user)->post('/tickets', [
            'title' => $sqlPayload,
            'description' => 'Testing SQL injection.',
            'priority' => 'medium',
        ]);

        $this->assertDatabaseHas('tickets', [
            'user_id' => $this->user->id,
        ]);
    }

    // =========================
    // CSRF TEST
    // =========================

    public function test_csrf_vulnerable_endpoint_has_no_csrf_middleware(): void
    {
        $response = $this->call('POST', '/csrf-lab/vulnerable-transfer', [
            'amount' => 100,
            'to' => 'attacker',
        ]);

        $response->assertStatus(302);
    }

    public function test_guest_post_to_tickets_is_rejected(): void
    {
        $response = $this->post('/tickets', [
            'title' => 'Test Ticket dari Guest',
            'description' => 'Deskripsi panjang minimal dua puluh karakter.',
            'priority' => 'medium',
        ]);

        $response->assertStatus(302); // redirect ke login

        $this->assertDatabaseMissing('tickets', [
            'title' => 'Test Ticket dari Guest',
        ]);
    }
}