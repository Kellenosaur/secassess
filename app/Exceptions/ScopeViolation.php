<?php

namespace App\Exceptions;

use RuntimeException;

/** Thrown when a scan would touch something outside the authorized scope. */
class ScopeViolation extends RuntimeException
{
}
