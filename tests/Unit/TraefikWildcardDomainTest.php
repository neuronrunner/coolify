<?php

use App\Support\ValidationPatterns;

/**
 * @return array<int, string>
 */
function wildcardTraefikLabels(array $domains, string $ruleSyntax = 'v3', string $redirect = 'both', ?string $resolver = 'letsencrypt'): array
{
    return fqdnLabelsForTraefik(
        uuid: 'testuuid',
        domains: collect($domains),
        onlyPort: 3000,
        redirect_direction: $redirect,
        certificate_resolver: $resolver,
        traefik_rule_syntax: $ruleSyntax,
    )->values()->all();
}

/**
 * Traefik v3 HostRegexp uses Go RE2. The generated pattern uses only syntax that PCRE reads the same way.
 */
function wildcardRulePattern(string $rule): string
{
    preg_match('/HostRegexp\(`(.+?)`\)/', $rule, $matches);

    return '/'.str_replace('/', '\/', $matches[1]).'/';
}

it('generates a HostRegexp rule for a wildcard domain with Traefik v3', function () {
    $labels = wildcardTraefikLabels(['https://*.example.com']);

    expect($labels)
        ->toContain('traefik.http.routers.https-0-testuuid.rule=HostRegexp(`^[a-zA-Z0-9-]+\.example\.com$`) && PathPrefix(`/`)')
        ->toContain('traefik.http.routers.http-0-testuuid.rule=HostRegexp(`^[a-zA-Z0-9-]+\.example\.com$`) && PathPrefix(`/`)');
});

it('generates a template HostRegexp rule with Traefik v2', function () {
    expect(wildcardTraefikLabels(['https://*.example.com'], 'v2'))
        ->toContain('traefik.http.routers.https-0-testuuid.rule=HostRegexp(`{subdomain:[a-zA-Z0-9-]+}.example.com`) && PathPrefix(`/`)');
});

it('matches exactly one subdomain label of the wildcard domain', function (string $host, bool $matches) {
    $rule = collect(wildcardTraefikLabels(['https://*.example.com']))->first(fn (string $label) => str_contains($label, 'https-0-testuuid.rule='));

    expect(preg_match(wildcardRulePattern($rule), $host))->toBe($matches ? 1 : 0);
})->with([
    'tenant' => ['tenant.example.com', true],
    'tenant with dash' => ['tenant-1.example.com', true],
    'apex' => ['example.com', false],
    'two labels' => ['a.b.example.com', false],
    'dot not escaped' => ['tenantXexample.com', false],
    'other domain' => ['tenant.example.com.evil.com', false],
]);

it('escapes the base domain in the HostRegexp rule', function () {
    $rule = traefikHostRule('*.my-app.example.co.uk');

    expect($rule)->toBe('HostRegexp(`^[a-zA-Z0-9-]+\.my\-app\.example\.co\.uk$`)')
        ->and(preg_match(wildcardRulePattern($rule), 'tenant.my-app.example.co.uk'))->toBe(1)
        ->and(preg_match(wildcardRulePattern($rule), 'tenant.myXapp.example.co.uk'))->toBe(0);
});

it('gives wildcard routers a low priority so exact hosts win', function () {
    $labels = wildcardTraefikLabels(['https://*.example.com', 'https://*.example.com/api', 'https://app.example.com']);

    expect($labels)
        ->toContain('traefik.http.routers.https-0-testuuid.priority=1')
        ->toContain('traefik.http.routers.http-0-testuuid.priority=1')
        ->toContain('traefik.http.routers.https-1-testuuid.priority=4')
        ->and(collect($labels)->filter(fn (string $label) => str_contains($label, '-2-testuuid.priority')))->toBeEmpty();
});

it('requests one wildcard certificate from the resolver', function () {
    expect(wildcardTraefikLabels(['https://*.example.com']))
        ->toContain('traefik.http.routers.https-0-testuuid.tls.certresolver=letsencrypt')
        ->toContain('traefik.http.routers.https-0-testuuid.tls.domains[0].main=*.example.com');

    expect(collect(wildcardTraefikLabels(['https://*.example.com'], resolver: null))->filter(fn (string $label) => str_contains($label, 'tls.domains')))->toBeEmpty();
});

it('keeps the apex domain as a separate Host rule with its own certificate', function () {
    $labels = collect(wildcardTraefikLabels(['https://*.example.com', 'https://example.com']));

    expect($labels)->toContain('traefik.http.routers.https-1-testuuid.rule=Host(`example.com`) && PathPrefix(`/`)')
        ->and($labels->filter(fn (string $label) => str_contains($label, 'https-1-testuuid.tls.domains')))->toBeEmpty();
});

it('does not add www redirects to wildcard routers', function (string $redirect) {
    $labels = collect(wildcardTraefikLabels(['https://*.example.com'], redirect: $redirect));

    expect($labels->filter(fn (string $label) => str_contains($label, 'www')))->toBeEmpty();
})->with(['www', 'non-www']);

it('keeps ordinary domains on the Host rule without priority or TLS domains', function () {
    $labels = collect(wildcardTraefikLabels(['https://app.example.com']));

    expect($labels)->toContain('traefik.http.routers.https-0-testuuid.rule=Host(`app.example.com`) && PathPrefix(`/`)')
        ->and($labels->filter(fn (string $label) => str_contains($label, '.priority=') || str_contains($label, 'tls.domains')))->toBeEmpty();
});

it('accepts a wildcard that is the complete leftmost label', function (string $url) {
    expect(isValidDomainUrl($url))->toBeTrue()
        ->and(ValidationPatterns::validateApplicationDomains($url))->toBe([]);
})->with([
    'https://*.example.com',
    'http://*.example.com',
    'https://*.apps.example.co.uk/api',
]);

it('rejects other wildcard forms', function (string $url) {
    expect(isValidDomainUrl($url))->toBeFalse()
        ->and(ValidationPatterns::validateApplicationDomains($url))->not->toBe([]);
})->with([
    'https://foo*.example.com',
    'https://*foo.example.com',
    'https://foo.*.example.com',
    'https://*.*.example.com',
    'https://*.com',
    'https://*',
    'https://*.192.0.2.10',
    'https://.*.example.com',
]);

it('keeps wildcard domains when domains are normalized for storage', function () {
    expect(ValidationPatterns::normalizeApplicationDomains('https://*.Example.com,https://example.com'))
        ->toBe('https://*.example.com,https://example.com');
});
