<?php

namespace Tests\Feature\Security;

use App\Models\Ticket;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class AuthorizationTest extends TestCase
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

    // =========================
    // IDOR TEST
    // =========================

    public function test_user_cannot_view_other_users_ticket(): void
    {
        $userA = User::factory()->create();
        $userB = User::factory()->create();

        $ticket = Ticket::factory()->create([
            'user_id' => $userA->id,
        ]);

        $response = $this->actingAs($userB)
            ->get("/tickets/{$ticket->id}");

        $response->assertStatus(403);
    }

    public function test_user_cannot_edit_other_users_ticket(): void
    {
        $userA = User::factory()->create();
        $userB = User::factory()->create();

        $ticket = Ticket::factory()->create([
            'user_id' => $userA->id
        ]);

        $response = $this->actingAs($userB)
            ->put("/tickets/{$ticket->id}", [
                'title' => 'Hacked',
                'description' => 'Hacked',
                'priority' => 'high',
            ]);

        $response->assertStatus(403);
    }

    public function test_user_cannot_delete_other_users_ticket(): void
    {
        $userA = User::factory()->create();
        $userB = User::factory()->create();

        $ticket = Ticket::factory()->create([
            'user_id' => $userA->id
        ]);

        $response = $this->actingAs($userB)
            ->delete("/tickets/{$ticket->id}");

        $response->assertStatus(403);
    }

    public function test_user_cannot_delete_own_ticket(): void
    {
        $user = User::factory()->create();

        $ticket = Ticket::factory()->create([
            'user_id' => $user->id
        ]);

        $response = $this->actingAs($user)
            ->delete("/tickets/{$ticket->id}");

        $response->assertStatus(403);
    }

    // =========================
    // RBAC TEST
    // =========================

    public function test_user_cannot_access_admin_dashboard(): void
    {
        $user = User::factory()->create([
            'role' => 'user'
        ]);

        $response = $this->actingAs($user)->get('/admin');

        $response->assertStatus(403);
    }

    public function test_staff_cannot_access_admin_dashboard(): void
    {
        $staff = User::factory()->create([
            'role' => 'staff'
        ]);

        $response = $this->actingAs($staff)->get('/admin');

        $response->assertStatus(403);
    }

    public function test_admin_can_access_admin_dashboard(): void
    {
        $admin = User::factory()->create([
            'role' => 'admin'
        ]);

        $response = $this->actingAs($admin)->get('/admin');

        $response->assertStatus(200);
    }

    public function test_admin_can_view_any_ticket(): void
    {
        $admin = User::factory()->create([
            'role' => 'admin'
        ]);

        $user = User::factory()->create();

        $ticket = Ticket::factory()->create([
            'user_id' => $user->id
        ]);

        $response = $this->actingAs($admin)
            ->get("/tickets/{$ticket->id}");

        $response->assertStatus(200);
    }

    public function test_admin_can_delete_any_ticket(): void
    {
        $admin = User::factory()->create([
            'role' => 'admin'
        ]);

        $user = User::factory()->create();

        $ticket = Ticket::factory()->create([
            'user_id' => $user->id
        ]);

        $response = $this->actingAs($admin)
            ->delete("/tickets/{$ticket->id}");

        $response->assertStatus(302); // redirect

        $this->assertDatabaseMissing('tickets', [
            'id' => $ticket->id
        ]);
    }

    public function test_user_can_view_own_ticket(): void
    {
        $user = User::factory()->create();

        $ticket = Ticket::factory()->create([
            'user_id' => $user->id
        ]);

        $response = $this->actingAs($user)
            ->get("/tickets/{$ticket->id}");

        $response->assertStatus(200);
    }

    public function test_staff_can_view_any_ticket(): void
    {
        $staff = User::factory()->create([
            'role' => 'staff'
        ]);

        $user = User::factory()->create();

        $ticket = Ticket::factory()->create([
            'user_id' => $user->id
        ]);

        $response = $this->actingAs($staff)
            ->get("/tickets/{$ticket->id}");

        $response->assertStatus(200);
    }
}