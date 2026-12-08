<?php

declare(strict_types=1);

namespace BeSmartAndPro\MyPassport;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use League\OAuth2\Client\Provider\GenericProvider;
use League\OAuth2\Client\Token\AccessTokenInterface;
use RuntimeException;
use GuzzleHttp\ClientInterface;
use Psr\Http\Message\ResponseInterface;
use Fig\Http\Message\RequestMethodInterface as Request;

final readonly class MyPassportClient
{
    public function __construct(private GenericProvider $provider, private ClientInterface $http, private string $issuer, private string $clientId)
    {
    }

    /** @param list<string> $scopes */
    public function begin(array $scopes = ['openid'], ?string $language = null): AuthorizationSession
    {
        $nonce = bin2hex(random_bytes(32));
        $options = ['scope' => array_values(array_unique(['openid', ...$scopes])), 'nonce' => $nonce];

        if ($language !== null) {
            $options['ui_locales'] = $language;
        }

        $url = $this->provider->getAuthorizationUrl($options);

        return new AuthorizationSession($url, $this->provider->getState(), $nonce, $this->provider->getPkceCode(), time());
    }

    public function complete(AuthorizationSession $session, string $code, string $state): LoginResult
    {
        if (!hash_equals($session->getState(), $state) || $session->getCreatedAt() < time() - 600 || $session->getCreatedAt() > time() + 30) {
            throw new RuntimeException('Invalid or expired authorization state.');
        }

        $this->provider->setPkceCode($session->getVerifier());
        $token = $this->provider->getAccessToken('authorization_code', ['code' => $code]);
        $idToken = $token->getValues()['id_token'] ?? null;

        if (!is_string($idToken)) {
            throw new RuntimeException('Missing ID token.');
        }

        $keys = $this->decode($this->http->request(Request::METHOD_GET, $this->issuer . '/.well-known/jwks.json', ['allow_redirects' => false]));

        foreach ($keys['keys'] ?? [] as $key) {
            if (($key['alg'] ?? null) !== 'RS256' || ($key['kty'] ?? null) !== 'RSA') {
                throw new RuntimeException('Unexpected signing key algorithm.');
            }
        }

        $claims = JWT::decode($idToken, JWK::parseKeySet($keys));
        $aud = is_string($claims->aud ?? null) ? [$claims->aud] : ($claims->aud ?? []);
        $hash = rtrim(strtr(base64_encode(substr(hash('sha256', $token->getToken(), true), 0, 16)), '+/', '-_'), '=');

        if (
            ($claims->iss ?? null) !== $this->issuer || !in_array($this->clientId, $aud, true)
            || count($aud) > 1 && ($claims->azp ?? null) !== $this->clientId
            || !is_string($claims->nonce ?? null) || !hash_equals($session->getNonce(), $claims->nonce)
            || !is_string($claims->sub ?? null) || $claims->sub === ''
            || (!is_int($claims->exp ?? null) && !is_float($claims->exp ?? null)) || !is_finite($claims->exp)
            || (!is_int($claims->iat ?? null) && !is_float($claims->iat ?? null)) || !is_finite($claims->iat) || $claims->iat > time() + 30
            || !is_string($claims->at_hash ?? null) || !hash_equals($hash, $claims->at_hash)
        ) {
            throw new RuntimeException('Invalid OpenID Connect claims.');
        }

        return new LoginResult($token, $claims->iss, $claims->sub);
    }

    public function refresh(string $refreshToken): AccessTokenInterface
    {
        return $this->provider->getAccessToken('refresh_token', ['refresh_token' => $refreshToken]);
    }

    /** @return array<string, scalar|array<array-key, scalar|array<array-key, scalar|array<array-key, scalar|null>|null>|null>|null> */
    public function profile(string $accessToken): array
    {
        return $this->decode($this->http->request(Request::METHOD_GET, $this->issuer . '/api/profile', [
            'headers' => ['Authorization' => 'Bearer ' . $accessToken], 'allow_redirects' => false, 'http_errors' => false,
        ]));
    }

    /**
     * @param array<string, string|int|float|bool|list<string>|array<string, string|int|float|bool|list<string>|null>|null> $variables
     * @return array<string, scalar|array<array-key, scalar|array<array-key, scalar|array<array-key, scalar|null>|null>|null>|null>
     */
    public function graphql(string $accessToken, string $query, array $variables = []): array
    {
        return $this->decode($this->http->request(Request::METHOD_POST, $this->issuer . '/api/graphql', [
            'headers' => ['Authorization' => 'Bearer ' . $accessToken], 'allow_redirects' => false,
            'json' => ['query' => $query, 'variables' => (object) $variables],
            'http_errors' => false,
        ]));
    }

    /** @return array{url: string, expires_in: int} */
    public function widget(string $accessToken, string $addressId): array
    {
        $data = $this->decode($this->http->request(Request::METHOD_POST, $this->issuer . '/api/widget-sessions', [
            'headers' => ['Authorization' => 'Bearer ' . $accessToken], 'json' => ['address_id' => $addressId], 'allow_redirects' => false,
        ]));

        if (!isset($data['url'], $data['expires_in']) || !is_string($data['url']) || !is_int($data['expires_in'])) {
            throw new RuntimeException('Invalid widget session response.');
        }

        return ['url' => $data['url'], 'expires_in' => $data['expires_in']];
    }
    /** @return array<string, scalar|array<array-key, scalar|array<array-key, scalar|array<array-key, scalar|null>|null>|null>|null> */
    private function decode(ResponseInterface $response): array
    {
        if ($response->getStatusCode() === 428) {
            $error = json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR);
            $url = $error['approval_url'] ?? null;

            if (($error['error'] ?? null) === 'interaction_required' && is_string($url) && str_starts_with($url, $this->issuer . '/ultra-security?')) {
                throw new ApprovalRequired($url);
            }
        }

        if ($response->getStatusCode() < 200 || $response->getStatusCode() >= 300) {
            throw new RuntimeException('mypassport API returned HTTP ' . $response->getStatusCode());
        }

        $data = json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR);

        if (!is_array($data)) {
            throw new RuntimeException('Expected a JSON object.');
        }

        return $data;
    }
}
