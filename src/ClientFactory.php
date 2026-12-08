<?php

declare(strict_types=1);

namespace BeSmartAndPro\MyPassport;

use InvalidArgumentException;
use League\OAuth2\Client\Provider\GenericProvider;
use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;

final class ClientFactory
{
    public static function create(string $issuer, string $clientId, string $secret, string $redirectUri, ?ClientInterface $http = null): MyPassportClient
    {
        $issuer = rtrim($issuer, '/');
        $parts = parse_url($issuer);

        if (
            $parts === false || !isset($parts['scheme'], $parts['host']) || (isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment']))
            || ($parts['scheme'] !== 'https' && !($parts['scheme'] === 'http' && in_array($parts['host'], ['localhost', '127.0.0.1'], true)))
        ) {
            throw new InvalidArgumentException('Use an HTTPS issuer (HTTP only on localhost).');
        }

        $http ??= new Client(['allow_redirects' => false]);
        $provider = new GenericProvider([
            'clientId' => $clientId, 'clientSecret' => $secret, 'redirectUri' => $redirectUri,
            'urlAuthorize' => $issuer . '/mobile/authorize', 'urlAccessToken' => $issuer . '/oauth/token',
            'urlResourceOwnerDetails' => $issuer . '/oauth/userinfo', 'scopeSeparator' => ' ',
            'pkceMethod' => 'S256',
        ], ['httpClient' => $http]);

        return new MyPassportClient($provider, $http, $issuer, $clientId);
    }
}
