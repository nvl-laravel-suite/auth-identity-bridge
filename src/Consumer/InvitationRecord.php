<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Consumer;

use IdentityPlatform\Laravel\Authorization\Contract;
use IdentityPlatform\Laravel\Exceptions\IdentityException;
use JsonSerializable;

/**
 * Validated, immutable representation of an application invitation returned by the Identity Platform.
 *
 * @api
 *
 * @phpstan-type InvitationRole array{id: non-empty-string, name: string}
 * @phpstan-type InvitationArray array{
 *     id: non-empty-string,
 *     email: non-empty-string,
 *     applicationId: non-empty-string,
 *     applicationName: string|null,
 *     organizationId: non-empty-string|null,
 *     organizationName: string|null,
 *     membershipRole: 'owner'|'admin'|'member'|null,
 *     roles: list<InvitationRole>,
 *     metadata: array<string, bool|float|int|string|null>,
 *     version: positive-int,
 *     status: 'pending'|'accepted'|'revoked'|'expired',
 *     createdAt: non-empty-string,
 *     expiresAt: non-empty-string,
 *     acceptedSubjectId: non-empty-string|null
 * }
 */
final readonly class InvitationRecord implements JsonSerializable
{
    /**
     * @param  non-empty-string  $id
     * @param  non-empty-string  $email
     * @param  non-empty-string  $applicationId
     * @param  non-empty-string|null  $organizationId
     * @param  'owner'|'admin'|'member'|null  $membershipRole
     * @param  list<InvitationRole>  $roles
     * @param  array<string, bool|float|int|string|null>  $metadata
     * @param  positive-int  $version
     * @param  'pending'|'accepted'|'revoked'|'expired'  $status
     * @param  non-empty-string  $createdAt
     * @param  non-empty-string  $expiresAt
     * @param  non-empty-string|null  $acceptedSubjectId
     */
    public function __construct(
        public string $id,
        public string $email,
        public string $applicationId,
        public ?string $applicationName,
        public ?string $organizationId,
        public ?string $organizationName,
        public ?string $membershipRole,
        public array $roles,
        public array $metadata,
        public int $version,
        public string $status,
        public string $createdAt,
        public string $expiresAt,
        public ?string $acceptedSubjectId = null,
    ) {}

    /**
     * Construct a typed record from a ConsumerContract-validated provider payload.
     *
     * @param  array<array-key, mixed>  $data
     */
    public static function fromArray(array $data): self
    {
        $id = $data['id'] ?? null;
        $email = $data['email'] ?? null;
        $applicationId = $data['applicationId'] ?? null;
        $applicationName = $data['applicationName'] ?? null;
        $organizationId = $data['organizationId'] ?? null;
        $organizationName = $data['organizationName'] ?? null;
        $membershipRole = $data['membershipRole'] ?? null;
        $rolesRaw = $data['roles'] ?? null;
        $metadataRaw = $data['metadata'] ?? null;
        $version = $data['version'] ?? null;
        $status = $data['status'] ?? null;
        $createdAt = $data['createdAt'] ?? null;
        $expiresAt = $data['expiresAt'] ?? null;
        $acceptedSubjectId = $data['acceptedSubjectId'] ?? null;

        Contract::require(
            is_string($id) && $id !== ''
            && is_string($email) && $email !== ''
            && is_string($applicationId) && $applicationId !== ''
            && ($applicationName === null || is_string($applicationName))
            && ($organizationId === null || (is_string($organizationId) && $organizationId !== ''))
            && ($organizationName === null || is_string($organizationName))
            && ($membershipRole === null || in_array($membershipRole, ['owner', 'admin', 'member'], true))
            && is_array($rolesRaw) && array_is_list($rolesRaw)
            && is_array($metadataRaw)
            && is_string($createdAt) && $createdAt !== ''
            && is_string($expiresAt) && $expiresAt !== ''
            && ($acceptedSubjectId === null || (is_string($acceptedSubjectId) && $acceptedSubjectId !== '')),
            'invalid_consumer_response',
            502,
        );
        if (! is_int($version) || $version < 1) {
            throw new IdentityException('invalid_consumer_response', 502);
        }
        $normalizedStatus = match ($status) {
            'pending', 'accepted', 'revoked', 'expired' => $status,
            default => throw new IdentityException('invalid_consumer_response', 502),
        };

        /** @var list<InvitationRole> $roles */
        $roles = [];
        foreach ($rolesRaw as $role) {
            Contract::require(is_array($role) && is_string($role['id'] ?? null) && $role['id'] !== '' && is_string($role['name'] ?? null), 'invalid_consumer_response', 502);
            $roles[] = ['id' => $role['id'], 'name' => $role['name']];
        }

        /** @var array<string, bool|float|int|string|null> $metadata */
        $metadata = [];
        foreach ($metadataRaw as $key => $value) {
            Contract::require(is_string($key) && ($value === null || is_bool($value) || is_int($value) || is_float($value) || is_string($value)), 'invalid_consumer_response', 502);
            $metadata[$key] = $value;
        }

        return new self(
            id: $id,
            email: $email,
            applicationId: $applicationId,
            applicationName: $applicationName,
            organizationId: $organizationId,
            organizationName: $organizationName,
            membershipRole: $membershipRole,
            roles: $roles,
            metadata: $metadata,
            version: $version,
            status: $normalizedStatus,
            createdAt: $createdAt,
            expiresAt: $expiresAt,
            acceptedSubjectId: $acceptedSubjectId,
        );
    }

    /** @return InvitationArray */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'email' => $this->email,
            'applicationId' => $this->applicationId,
            'applicationName' => $this->applicationName,
            'organizationId' => $this->organizationId,
            'organizationName' => $this->organizationName,
            'membershipRole' => $this->membershipRole,
            'roles' => $this->roles,
            'metadata' => $this->metadata,
            'version' => $this->version,
            'status' => $this->status,
            'createdAt' => $this->createdAt,
            'expiresAt' => $this->expiresAt,
            'acceptedSubjectId' => $this->acceptedSubjectId,
        ];
    }

    /** @return InvitationArray */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
