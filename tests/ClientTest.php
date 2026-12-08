<?php

declare(strict_types=1);

namespace BeSmartAndPro\MyPassport\Tests;

use BeSmartAndPro\MyPassport\AuthorizationSession;
use BeSmartAndPro\MyPassport\SignInLabel;
use BeSmartAndPro\MyPassport\ClientFactory;
use BeSmartAndPro\MyPassport\MyPassportClient;
use Firebase\JWT\JWT;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use BeSmartAndPro\MyPassport\ApprovalRequired;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use League\OAuth2\Client\Provider\GenericProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use InvalidArgumentException;
use Fig\Http\Message\RequestMethodInterface as Request;

final class ClientTest extends TestCase
{
    public function testWidgetResponseContainsTheDocumentedFields(): void
    {
        $data = ['url' => 'https://passport.example/widget/ticket', 'expires_in' => 60];
        $http = new Client(['handler' => new MockHandler([new Response(200, [], json_encode($data, JSON_THROW_ON_ERROR))])]);
        $client = ClientFactory::create('https://passport.example', 'client', 'secret', 'https://shop.example/callback', $http);
        self::assertSame($data, $client->widget('access-token', 'address-id'));
    }

    public function testWidgetRejectsMalformedSessionResponses(): void
    {
        $http = new Client(['handler' => new MockHandler([new Response(200, [], '{"url": false, "expires_in": "60"}')])]);
        $client = ClientFactory::create('https://passport.example', 'client', 'secret', 'https://shop.example/callback', $http);
        $this->expectException(RuntimeException::class);
        $client->widget('access-token', 'address-id');
    }

    public function testUltraApprovalUrlIsExposedWithoutFollowingIt(): void
    {
        $url = 'https://passport.example/ultra-security?approval=request-id';
        $http = new Client(['handler' => new MockHandler([new Response(428, [], json_encode(['error' => 'interaction_required', 'approval_url' => $url], JSON_THROW_ON_ERROR))])]);
        $client = ClientFactory::create('https://passport.example', 'client', 'secret', 'https://shop.example/callback', $http);

        try {
            $client->profile('access-token');
            self::fail('Expected user approval.');
        } catch (ApprovalRequired $exception) {
            self::assertSame($url, $exception->getApprovalUrl());
        }
    }

    public function testSignInLabelsNormalizeLanguageTagsAndFallback(): void
    {
        [$client] = $this->fixture();
        parse_str(parse_url($client->begin(language: 'de')->getUrl(), PHP_URL_QUERY), $query);
        self::assertSame('de', $query['ui_locales']);
        self::assertSame(SignInLabel::forLocale('de'), SignInLabel::forLocale('de-DE'));
        self::assertSame(SignInLabel::forLocale('nb'), SignInLabel::forLocale('no-NO'));
        self::assertSame(SignInLabel::forLocale('en'), SignInLabel::forLocale('zz'));
        self::assertNotSame(SignInLabel::forLocale('pl'), SignInLabel::forLocale('en'));
    }

    public function testSignedLoginVerifiesNonceAndIdentity(): void
    {
        [$client, $session, $handler, $private] = $this->fixture();
        $handler->append($this->token($session, $private));
        $result = $client->complete($session, 'code', $session->getState());
        self::assertSame('pairwise-subject', $result->getSubject());
        self::assertSame('https://passport.example', $result->getIssuer());
        self::assertSame('access-token', $result->getToken()->getToken());
        parse_str(parse_url($session->getUrl(), PHP_URL_QUERY), $query);
        self::assertSame('S256', $query['code_challenge_method']);
        self::assertSame($this->encode(hash('sha256', $session->getVerifier(), true)), $query['code_challenge']);
    }

    public function testIncorrectStateIsRejectedBeforeNetwork(): void
    {
        [$client, $session] = $this->fixture();
        $this->expectException(RuntimeException::class);
        $client->complete($session, 'code', 'wrong-state');
    }

    public function testFractionalNumericDatesAreAccepted(): void
    {
        [$client, $session, $handler, $private] = $this->fixture();
        $handler->append($this->token($session, $private, ['iat' => time() - 1 + 0.125, 'exp' => time() + 600.125]));
        self::assertSame('pairwise-subject', $client->complete($session, 'code', $session->getState())->getSubject());
    }

    public function testStringDatesAreRejected(): void
    {
        [$client, $session, $handler, $private] = $this->fixture();
        $handler->append($this->token($session, $private, ['iat' => (string) time()]));
        $this->expectException(RuntimeException::class);
        $client->complete($session, 'code', $session->getState());
    }

    public function testWrongNonceIsRejected(): void
    {
        [$client, $session, $handler, $private] = $this->fixture();
        $handler->append($this->token($session, $private, ['nonce' => 'wrong']));
        $this->expectException(RuntimeException::class);
        $client->complete($session, 'code', $session->getState());
    }

    public function testWrongAudienceIsRejected(): void
    {
        [$client, $session, $handler, $private] = $this->fixture();
        $handler->append($this->token($session, $private, ['aud' => 'other-client']));
        $this->expectException(RuntimeException::class);
        $client->complete($session, 'code', $session->getState());
    }

    public function testBadSignatureIsRejected(): void
    {
        [$client, $session, $handler] = $this->fixture();
        $other = openssl_pkey_new(['private_key_bits' => 2048]);
        openssl_pkey_export($other, $private);
        $handler->append($this->token($session, $private));
        $this->expectException(RuntimeException::class);
        $client->complete($session, 'code', $session->getState());
    }

    public function testFactoryRejectsInsecureRemoteIssuer(): void
    {
        $this->expectException(InvalidArgumentException::class);
        ClientFactory::create('http://remote.example', 'client', 'secret', 'https://shop.example/callback', new Client());
    }

    public function testGraphqlUsesBearerPostAndDoesNotFollowRedirects(): void
    {
        $history = [];
        $handler = new MockHandler([new Response(200, [], '{"data":{"me":{"sub":"subject"}}}')]);
        $stack = HandlerStack::create($handler);
        $stack->push(Middleware::history($history));
        $http = new Client(['handler' => $stack]);
        $client = new MyPassportClient(new GenericProvider(['clientId' => 'client', 'urlAuthorize' => 'https://passport.example/mobile/authorize', 'urlAccessToken' => 'https://passport.example/oauth/token', 'urlResourceOwnerDetails' => 'https://passport.example/oauth/userinfo']), $http, 'https://passport.example', 'client');
        self::assertSame('subject', $client->graphql('access-token', '{ me { sub } }', ['id' => 'address-id'])['data']['me']['sub']);
        self::assertSame(Request::METHOD_POST, $history[0]['request']->getMethod());
        self::assertSame('Bearer access-token', $history[0]['request']->getHeaderLine('Authorization'));
        self::assertFalse($history[0]['options']['allow_redirects']);
        self::assertSame(['query' => '{ me { sub } }', 'variables' => ['id' => 'address-id']], json_decode((string) $history[0]['request']->getBody(), true));
    }

    /** @return array{MyPassportClient, AuthorizationSession, MockHandler, string} */
    private function fixture(): array
    {
        $privateKey = openssl_pkey_new(['private_key_bits' => 2048]);
        openssl_pkey_export($privateKey, $private);
        $details = openssl_pkey_get_details($privateKey);
        $jwk = ['keys' => [['kid' => 'test', 'kty' => 'RSA', 'use' => 'sig', 'alg' => 'RS256',
            'n' => $this->encode($details['rsa']['n']), 'e' => $this->encode($details['rsa']['e'])]]];
        $handler = new MockHandler();
        $provider = new GenericProvider(
            ['clientId' => 'client-id', 'clientSecret' => 'secret', 'redirectUri' => 'https://shop.example/callback',
            'urlAuthorize' => 'https://passport.example/oauth/authorize', 'urlAccessToken' => 'https://passport.example/oauth/token',
            'urlResourceOwnerDetails' => 'https://passport.example/oauth/userinfo', 'pkceMethod' => 'S256', 'scopeSeparator' => ' '],
            ['httpClient' => new Client(['handler' => $handler])]
        );
        $http = new Client(['handler' => new MockHandler([new Response(200, [], json_encode($jwk))])]);
        $client = new MyPassportClient($provider, $http, 'https://passport.example', 'client-id');

        return [$client, $client->begin(['given_name']), $handler, $private];
    }

    /** @param array<string, string|int|float> $overrides */
    private function token(AuthorizationSession $session, string $private, array $overrides = []): Response
    {
        $claims = array_replace(['iss' => 'https://passport.example', 'sub' => 'pairwise-subject', 'aud' => 'client-id',
            'iat' => time(), 'exp' => time() + 600, 'nonce' => $session->getNonce(),
            'at_hash' => $this->encode(substr(hash('sha256', 'access-token', true), 0, 16))], $overrides);
        $idToken = JWT::encode($claims, $private, 'RS256', 'test');

        return new Response(200, ['Content-Type' => 'application/json'], json_encode([
            'access_token' => 'access-token', 'expires_in' => 600, 'token_type' => 'Bearer', 'id_token' => $idToken,
        ]));
    }

    private function encode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
