<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\Identity\Exceptions;

use Illuminate\Contracts\Debug\ShouldntReport;
use RuntimeException;
use VnrLabs\Beehive\PlatformContracts\DescribesFailure;
use VnrLabs\Beehive\PlatformContracts\FailureInformation;

final class AuthenticationRejected extends RuntimeException implements DescribesFailure, ShouldntReport
{
    public const string FAILURE_CODE = 'identity.authentication_rejected';

    public const string TITLE_KEY = 'identity::errors.authentication_rejected';

    public function __construct()
    {
        parent::__construct(self::TITLE_KEY);
    }

    public function failureInformation(): FailureInformation
    {
        return new FailureInformation(self::FAILURE_CODE, self::TITLE_KEY);
    }
}
