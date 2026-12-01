<?php

use App\Enums\ProxyTypes;
use App\Livewire\Project\Application\General;
use App\Models\Application;
use App\Models\Environment;
use App\Models\InstanceSettings;
use App\Models\Project;
use App\Models\Server;
use App\Models\StandaloneDocker;
use App\Models\Team;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Str;
use Livewire\Livewire;

uses(RefreshDatabase::class);

const WILDCARD_DNS_PROXY_CONFIGURATION = <<<'YAML'
services:
  traefik:
    image: 'traefik:v3.6'
    command:
      - '--certificatesresolvers.letsencrypt.acme.dnschallenge=true'
      - '--certificatesresolvers.letsencrypt.acme.dnschallenge.provider=cloudflare'
YAML;

const WILDCARD_HTTP_PROXY_CONFIGURATION = <<<'YAML'
services:
  traefik:
    image: 'traefik:v3.6'
    command:
      - '--certificatesresolvers.letsencrypt.acme.httpchallenge=true'
      - '--certificatesresolvers.letsencrypt.acme.httpchallenge.entrypoint=http'
YAML;

beforeEach(function () {
    InstanceSettings::unguarded(fn () => InstanceSettings::firstOrCreate(['id' => 0]));

    $this->team = Team::factory()->create();
    $this->user = User::factory()->create();
    $this->team->members()->attach($this->user->id, ['role' => 'owner']);
    session(['currentTeam' => $this->team]);

    $plainTextToken = Str::random(40);
    $token = $this->user->tokens()->create([
        'name' => 'wildcard-domain-test-'.Str::random(6),
        'token' => hash('sha256', $plainTextToken),
        'abilities' => ['*'],
        'team_id' => $this->team->id,
    ]);
    $this->bearerToken = $token->getKey().'|'.$plainTextToken;

    $this->server = Server::factory()->create(['team_id' => $this->team->id]);
    $this->destination = StandaloneDocker::where('server_id', $this->server->id)->first();
    $this->project = Project::factory()->create(['team_id' => $this->team->id]);
    $this->environment = Environment::factory()->create(['project_id' => $this->project->id]);
});

function useProxy(Server $server, string $type, ?string $configuration = null, ?string $version = null): Server
{
    $server->forceFill([
        'proxy' => ['type' => $type, 'last_saved_proxy_configuration' => $configuration],
        'detected_traefik_version' => $version,
    ])->save();

    return $server->refresh();
}

function wildcardTestApplication(object $test, array $attributes = []): Application
{
    return Application::factory()->create([
        'environment_id' => $test->environment->id,
        'destination_id' => $test->destination->id,
        'destination_type' => $test->destination->getMorphClass(),
        'build_pack' => 'dockerimage',
        'ports_exposes' => '3000',
        'redirect' => 'both',
        'is_http_basic_auth_enabled' => false,
        'static_image' => 'nginx:alpine',
        'base_directory' => '/',
        ...$attributes,
    ]);
}

describe('server capability', function () {
    it('allows a wildcard HTTPS domain with a DNS-01 resolver', function () {
        $server = useProxy($this->server, ProxyTypes::TRAEFIK->value, WILDCARD_DNS_PROXY_CONFIGURATION);

        expect(wildcardDomainErrors($server, 'https://*.example.com'))->toBe([]);
    });

    it('rejects a wildcard HTTPS domain when the resolver uses HTTP-01', function () {
        $server = useProxy($this->server, ProxyTypes::TRAEFIK->value, WILDCARD_HTTP_PROXY_CONFIGURATION);

        expect(wildcardDomainErrors($server, 'https://*.example.com'))
            ->toHaveCount(1)
            ->and(wildcardDomainErrors($server, 'https://*.example.com')[0])->toContain("certificate resolver 'letsencrypt' does not use it");
    });

    it('checks the resolver that the resource selects', function () {
        $server = useProxy($this->server, ProxyTypes::TRAEFIK->value, WILDCARD_HTTP_PROXY_CONFIGURATION."\n      - '--certificatesresolvers.cloudflare.acme.dnschallenge.provider=cloudflare'");

        expect(wildcardDomainErrors($server, 'https://*.example.com', 'cloudflare'))->toBe([])
            ->and(wildcardDomainErrors($server, 'https://*.example.com'))->toHaveCount(1);
    });

    it('allows a wildcard HTTPS domain without a resolver, for own certificates', function () {
        $server = useProxy($this->server, ProxyTypes::TRAEFIK->value, WILDCARD_HTTP_PROXY_CONFIGURATION);

        expect(wildcardDomainErrors($server, 'https://*.example.com', 'none'))->toBe([]);
    });

    it('allows a wildcard HTTP domain without a DNS-01 resolver', function () {
        $server = useProxy($this->server, ProxyTypes::TRAEFIK->value, WILDCARD_HTTP_PROXY_CONFIGURATION);

        expect(wildcardDomainErrors($server, 'http://*.example.com'))->toBe([]);
    });

    it('rejects wildcard domains on proxies other than Traefik', function (string $proxyType) {
        $server = useProxy($this->server, $proxyType);

        expect(wildcardDomainErrors($server, 'http://*.example.com'))
            ->toBe(['Domain http://*.example.com: Wildcard domains are only supported with the Traefik proxy.']);
    })->with([ProxyTypes::CADDY->value, ProxyTypes::NONE->value]);

    it('does not check ordinary or already stored wildcard domains', function () {
        $server = useProxy($this->server, ProxyTypes::CADDY->value);

        expect(wildcardDomainErrors($server, 'https://app.example.com'))->toBe([])
            ->and(wildcardDomainErrors($server, 'https://app.example.com,https://*.example.com', storedDomains: 'https://*.example.com'))->toBe([])
            ->and(wildcardDomainErrors($server, 'https://*.example.com', storedDomains: 'http://*.example.com'))->toHaveCount(1);
    });

    it('detects the Traefik rule syntax', function (?string $version, ?string $configuration, string $syntax) {
        $server = useProxy($this->server, ProxyTypes::TRAEFIK->value, $configuration, $version);

        expect($server->traefikRuleSyntax())->toBe($syntax);
    })->with([
        'v3 detected' => ['v3.6.1', null, 'v3'],
        'v2 detected' => ['v2.11.0', null, 'v2'],
        'v2 image' => [null, "services:\n  traefik:\n    image: 'traefik:v2.11'", 'v2'],
        'v3 with v2 rule syntax' => ['3.6.1', "command:\n  - '--core.defaultRuleSyntax=v2'", 'v2'],
        'unknown' => [null, null, 'v3'],
    ]);
});

it('generates HostRegexp labels for a deployed wildcard application', function () {
    useProxy($this->server, ProxyTypes::TRAEFIK->value, WILDCARD_DNS_PROXY_CONFIGURATION, 'v2.11.0');
    $application = wildcardTestApplication($this, ['fqdn' => 'https://*.example.com']);

    $labels = generateLabelsApplication($application->fresh());

    expect($labels)
        ->toContain("traefik.http.routers.https-0-{$application->uuid}.rule=HostRegexp(`{subdomain:[a-zA-Z0-9-]+}.example.com`) && PathPrefix(`/`)")
        ->toContain("traefik.http.routers.https-0-{$application->uuid}.tls.domains[0].main=*.example.com");
});

describe('API', function () {
    it('saves a wildcard domain on a Traefik server with a DNS-01 resolver', function () {
        useProxy($this->server, ProxyTypes::TRAEFIK->value, WILDCARD_DNS_PROXY_CONFIGURATION);
        $application = wildcardTestApplication($this, ['fqdn' => 'https://app.example.com']);

        $this->withToken($this->bearerToken)
            ->patchJson("/api/v1/applications/{$application->uuid}", ['domains' => 'https://*.Example.com,https://example.com'])
            ->assertSuccessful();

        expect($application->fresh()->fqdn)->toBe('https://*.example.com,https://example.com');
    });

    it('rejects a wildcard domain without DNS-01 support', function () {
        useProxy($this->server, ProxyTypes::TRAEFIK->value, WILDCARD_HTTP_PROXY_CONFIGURATION);
        $application = wildcardTestApplication($this, ['fqdn' => 'https://app.example.com']);

        $this->withToken($this->bearerToken)
            ->patchJson("/api/v1/applications/{$application->uuid}", ['domains' => 'https://*.example.com'])
            ->assertUnprocessable()
            ->assertJsonPath('errors.domains.0', fn (string $message) => str_contains($message, 'DNS-01'));

        expect($application->fresh()->fqdn)->toBe('https://app.example.com');
    });

    it('rejects a wildcard domain on a Caddy server', function () {
        useProxy($this->server, ProxyTypes::CADDY->value);
        $application = wildcardTestApplication($this, ['fqdn' => 'https://app.example.com']);

        $this->withToken($this->bearerToken)
            ->patchJson("/api/v1/applications/{$application->uuid}", ['domains' => 'https://*.example.com'])
            ->assertUnprocessable()
            ->assertJsonPath('errors.domains.0', 'Domain https://*.example.com: Wildcard domains are only supported with the Traefik proxy.');
    });

    it('rejects invalid wildcard forms', function () {
        useProxy($this->server, ProxyTypes::TRAEFIK->value, WILDCARD_DNS_PROXY_CONFIGURATION);
        $application = wildcardTestApplication($this, ['fqdn' => 'https://app.example.com']);

        $this->withToken($this->bearerToken)
            ->patchJson("/api/v1/applications/{$application->uuid}", ['domains' => 'https://*.*.example.com'])
            ->assertUnprocessable();

        expect($application->fresh()->fqdn)->toBe('https://app.example.com');
    });
});

describe('General page', function () {
    beforeEach(fn () => $this->actingAs($this->user));

    it('rejects a new wildcard domain without DNS-01 support', function () {
        useProxy($this->server, ProxyTypes::TRAEFIK->value, WILDCARD_HTTP_PROXY_CONFIGURATION);
        $application = wildcardTestApplication($this, ['fqdn' => 'https://app.example.com']);

        Livewire::test(General::class, ['application' => $application])
            ->set('fqdn', 'https://*.example.com')
            ->call('submit', false)
            ->assertHasErrors('fqdn');

        expect($application->fresh()->fqdn)->toBe('https://app.example.com');
    });

    it('saves a new wildcard domain with a DNS-01 resolver', function () {
        useProxy($this->server, ProxyTypes::TRAEFIK->value, WILDCARD_DNS_PROXY_CONFIGURATION);
        $application = wildcardTestApplication($this, ['fqdn' => 'https://app.example.com']);

        Livewire::test(General::class, ['application' => $application])
            ->set('fqdn', 'https://*.example.com')
            ->call('submit', false)
            ->assertHasNoErrors();

        expect($application->fresh()->fqdn)->toBe('https://*.example.com');
    });

    it('keeps saving other fields when a stored wildcard domain is not supported', function () {
        useProxy($this->server, ProxyTypes::CADDY->value);
        $application = wildcardTestApplication($this);
        Application::query()->whereKey($application->id)->update(['fqdn' => 'https://*.example.com']);

        Livewire::test(General::class, ['application' => $application->fresh()])
            ->set('startCommand', 'node server.js')
            ->call('submit', false)
            ->assertHasNoErrors();

        expect($application->fresh())
            ->fqdn->toBe('https://*.example.com')
            ->start_command->toBe('node server.js');
    });
});
