<?php

declare(strict_types=1);

use Illuminate\Foundation\Auth\User;
use Laravel\Sanctum\HasApiTokens;

final class SanctumAccount extends User
{
    use HasApiTokens;

    protected $table = 'host_accounts';

    protected $guarded = [];

    public $timestamps = false;
}
