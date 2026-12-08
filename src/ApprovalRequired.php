<?php

declare(strict_types=1);

namespace BeSmartAndPro\MyPassport;

use RuntimeException;

final class ApprovalRequired extends RuntimeException
{
    public function __construct(private readonly string $approvalUrl)
    {
        parent::__construct('Ultra Security requires approval for this data retrieval.');
    }

    public function getApprovalUrl(): string
    {
        return $this->approvalUrl;
    }
}
