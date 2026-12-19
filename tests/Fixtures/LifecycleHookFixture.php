<?php

declare(strict_types=1);

use VnrLabs\Beehive\PlatformHookContracts\HookArguments;
use VnrLabs\Beehive\PlatformHookContracts\HookContext;
use VnrLabs\Beehive\PlatformHookContracts\HookDispatcher;

final class LifecycleHookFixture implements HookDispatcher
{
    public array $actions = [];

    public ?Closure $observe = null;

    public ?Closure $filter = null;

    public function doAction(string $name, ?HookArguments $arguments = null, ?HookContext $context = null): void
    {
        $this->actions[] = [$name, $arguments?->all(), $context];
        $this->observe?->__invoke($name);
    }

    public function applyFilters(string $name, mixed $value, ?HookArguments $arguments = null, ?HookContext $context = null): mixed
    {
        return $this->filter === null ? $value : ($this->filter)($value);
    }
}
