<?php

declare(strict_types=1);

return [
    'invalid_authentication_decision' => 'The authentication policy must return a native authorization response.',
    'authentication_rejected' => 'Sign-in failed.',
    'unsupported_guard' => 'This authentication guard does not support the requested operation.',
    'invalid_principal_mapping' => 'The verified identity could not be mapped.',
    'invalid_principal_enrichment' => 'Enrichment returned an invalid principal.',
    'persistent_token_required' => 'This operation requires a current personal access token.',
    'unsupported_token_owner' => 'This identity does not support personal access tokens.',
    'token_operation_failed' => 'The personal access token could not be created.',
    'token_operation_denied' => 'The personal access token operation is not allowed.',
];
