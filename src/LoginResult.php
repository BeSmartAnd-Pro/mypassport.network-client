<?php

declare(strict_types=1);

namespace BeSmartAndPro\MyPassport;

use League\OAuth2\Client\Token\AccessTokenInterface;

final readonly class LoginResult
{
    public function __construct(private AccessTokenInterface $token, private string $issuer, private string $subject)
    {
    }

    public function getToken(): AccessTokenInterface
    {
        return $this->token;
    }
    public function getIssuer(): string
    {
        return $this->issuer;
    }
    public function getSubject(): string
    {
        return $this->subject;
    }
}
