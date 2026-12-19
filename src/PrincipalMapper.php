<?php

declare(strict_types=1);

namespace VnrLabs\Beehive\Identity;

use Illuminate\Contracts\Auth\Authenticatable;
use VnrLabs\Beehive\PlatformContracts\PrincipalUser;

interface PrincipalMapper
{
    public function map(Authenticatable $identity, string $guardName): PrincipalUser;
}
