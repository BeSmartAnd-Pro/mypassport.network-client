<?php

declare(strict_types=1);

namespace BeSmartAndPro\MyPassport;

final readonly class AuthorizationSession
{
    public function __construct(
        private string $url,
        private string $state,
        private string $nonce,
        private string $verifier,
        private int $createdAt,
    ) {
    }

    public function getUrl(): string
    {
        return $this->url;
    }
    public function getState(): string
    {
        return $this->state;
    }
    public function getNonce(): string
    {
        return $this->nonce;
    }
    public function getVerifier(): string
    {
        return $this->verifier;
    }
    public function getCreatedAt(): int
    {
        return $this->createdAt;
    }
}
