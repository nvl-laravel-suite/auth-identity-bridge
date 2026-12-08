<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Users\Transforms;

use IdentityPlatform\Laravel\Authorization\Contract;
use IdentityPlatform\Laravel\Users\NativeValueTransform;

final class NullableTimestamp implements NativeValueTransform
{
    /**
     * @param  array<array-key, mixed>  $options
     */
    public static function validate(array $options): void
    {
        Contract::require($options === [], 'identity_user_mapping_invalid', 503);
    }

    /**
     * @param  array<array-key, mixed>  $options
     */
    public function transform(mixed $value, array $options): mixed
    {
        if ($value === null) {
            return null;
        }
        if ($value instanceof \DateTimeInterface) {
            return \DateTimeImmutable::createFromInterface($value);
        }
        Contract::require(is_string($value) && Contract::date($value) !== null, 'native_transform_invalid', 503);

        return new \DateTimeImmutable($value);
    }
}
