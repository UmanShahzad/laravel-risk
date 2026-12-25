<?php

declare(strict_types=1);

namespace Cbox\Risk\Signals;

use Cbox\Risk\Contracts\Signal;
use Cbox\Risk\ValueObjects\RiskContext;
use Cbox\Risk\ValueObjects\SignalResult;
use Illuminate\Contracts\Cache\Repository as Cache;
use Illuminate\Support\Facades\Http;

/**
 * Flags a request arriving through a VPN or a proxy, as VPNDetection reports it.
 * Opt-in (the request IP is sent to their API). Plenty of real users are on a VPN,
 * so this is a moderate signal like {@see TorExitSignal}. The answer is cached per
 * IP and the lookup runs with a short timeout and fails open.
 *
 * A free key answers `is_vpn`, a paid one the proxy flags too. A flag the answer
 * leaves out is unknown, and scores nothing.
 */
final class VpnDetectionSignal implements Signal
{
    private const ENDPOINT = 'https://api.vpndetection.io/';

    private const FLAGS = [
        'is_vpn' => 'VPN',
        'is_resproxy' => 'residential proxy',
        'is_dcproxy' => 'datacenter proxy',
        'is_mobproxy' => 'mobile proxy',
        'is_ispproxy' => 'ISP proxy',
        'is_pubproxy' => 'public proxy',
    ];

    public function __construct(
        private readonly Cache $cache,
        private readonly string $apiKey = '',
        private readonly float $points = 20.0,
        private readonly int $cacheTtl = 3600,
        private readonly int $timeout = 2,
    ) {}

    public function key(): string
    {
        return 'ip.vpndetection';
    }

    public function evaluate(RiskContext $context): ?SignalResult
    {
        if ($context->ip === null || filter_var($context->ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE) === false) {
            return null;
        }

        $kind = $this->kind($context->ip);

        if ($kind === '') {
            return null;
        }

        return new SignalResult($this->key(), $this->points, "request comes through a {$kind}", ['kind' => $kind]);
    }

    /**
     * What the address is, or an empty string when no flag is set.
     */
    private function kind(string $ip): string
    {
        $cacheKey = 'cbox-risk:vpndetection:'.$ip;
        $cached = $this->cache->get($cacheKey);

        if (is_string($cached)) {
            return $cached;
        }

        $request = Http::timeout($this->timeout)->acceptJson()->withUserAgent('cboxdk/laravel-risk');

        if ($this->apiKey !== '') {
            $request = $request->withToken($this->apiKey);
        }

        $response = $request->get(self::ENDPOINT.$ip);
        $kind = '';

        if ($response->successful()) {
            foreach (self::FLAGS as $flag => $label) {
                if ($response->json($flag) === true) {
                    $kind = $label;

                    break;
                }
            }
        }

        $this->cache->put($cacheKey, $kind, $this->cacheTtl);

        return $kind;
    }
}
