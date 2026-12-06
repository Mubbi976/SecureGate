<?php
declare(strict_types=1);

namespace SecureGate\Services;

use SecureGate\Core\AuthorizationException;
use SecureGate\Core\Database;
use SecureGate\Core\ValidationException;

/**
 * Layer 3C: Discretionary Access Control (DAC) Service.
 * Manages resource ownership and per-user discretionary ACLs.
 */
class DacService
{
    private Database $db;
    private AuditLogger $audit;

    private const ACTION_COLUMN_MAP = [
        'read'     => 'can_read',
        'write'    => 'can_write',
        'update'   => 'can_update',
        'delete'   => 'can_delete',
        'download' => 'can_download',
        'share'    => 'can_share',
    ];

    public function __construct(Database $db, AuditLogger $audit)
    {
        $this->db = $db;
        $this->audit = $audit;
    }

    public function evaluate(int $userId, array $resource, string $action): array
    {
        $action = strtolower($action);
        if ((int) ($resource['owner_id'] ?? 0) === $userId) {
            return [
                'allowed' => true,
                'via'     => 'owner',
                'reason'  => 'DAC: User is the resource owner.',
            ];
        }

        $col = self::ACTION_COLUMN_MAP[$action] ?? null;
        if ($col === null) {
            return [
                'allowed' => false,
                'via'     => 'none',
                'reason'  => "DAC: Unsupported resource action '{$action}'.",
            ];
        }

        $grant = $this->db->fetchOne(
            'SELECT * FROM resource_permissions
             WHERE resource_id = ? AND user_id = ?
               AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP())
             LIMIT 1',
            [(int) $resource['id'], $userId]
        );

        if ($grant !== null && (int) ($grant[$col] ?? 0) === 1) {
            return [
                'allowed' => true,
                'via'     => 'dac_grant',
                'reason'  => "DAC: Explicit discretionary '{$action}' grant exists for user.",
            ];
        }

        return [
            'allowed' => false,
            'via'     => 'none',
            'reason'  => "DAC: User is not the owner and has no discretionary '{$action}' permission on this resource.",
        ];
    }

    public function canManageShares(int $userId, array $resource, bool $isSuperAdmin = false): bool
    {
        if ((int) $resource['owner_id'] === $userId || $isSuperAdmin) {
            return true;
        }
        $grant = $this->db->fetchOne(
            'SELECT can_share FROM resource_permissions
             WHERE resource_id = ? AND user_id = ? AND can_share = 1
               AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP())',
            [(int) $resource['id'], $userId]
        );
        return $grant !== null;
    }

    public function grantPermission(
        int $resourceId,
        int $targetUserId,
        array $permissions,
        int $actorUserId,
        bool $actorIsSuperAdmin = false,
        ?string $expiresAt = null
    ): void {
        $resource = $this->db->fetchOne('SELECT * FROM resources WHERE id = ?', [$resourceId]);
        if ($resource === null) {
            throw new ValidationException('Resource not found.');
        }

        if (!$this->canManageShares($actorUserId, $resource, $actorIsSuperAdmin)) {
            $this->audit->log('dac_share_denied', 'resource', 'share', 'DENIED', $actorUserId, null, $resourceId, 'Only the resource owner or authorized sharer can grant DAC permissions.', null, 'high');
            throw new AuthorizationException('Only the resource owner or authorized sharer can modify DAC permissions.');
        }

        if ($targetUserId === (int) $resource['owner_id']) {
            throw new ValidationException('The resource owner already holds full discretionary ownership.');
        }

        $targetUser = $this->db->fetchOne('SELECT id, username FROM users WHERE id = ?', [$targetUserId]);
        if ($targetUser === null) {
            throw new ValidationException('Target user not found.');
        }

        $canRead     = !empty($permissions['can_read']) ? 1 : 0;
        $canWrite    = !empty($permissions['can_write']) ? 1 : 0;
        $canUpdate   = !empty($permissions['can_update']) ? 1 : 0;
        $canDelete   = !empty($permissions['can_delete']) ? 1 : 0;
        $canDownload = !empty($permissions['can_download']) ? 1 : 0;
        $canShare    = !empty($permissions['can_share']) ? 1 : 0;

        $this->db->execute(
            'INSERT INTO resource_permissions
             (resource_id, user_id, can_read, can_write, can_update, can_delete, can_download, can_share, granted_by, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE
               can_read = VALUES(can_read),
               can_write = VALUES(can_write),
               can_update = VALUES(can_update),
               can_delete = VALUES(can_delete),
               can_download = VALUES(can_download),
               can_share = VALUES(can_share),
               granted_by = VALUES(granted_by),
               expires_at = VALUES(expires_at)',
            [$resourceId, $targetUserId, $canRead, $canWrite, $canUpdate, $canDelete, $canDownload, $canShare, $actorUserId, $expiresAt]
        );

        $this->audit->log(
            'dac_permission_granted',
            'resource',
            'share',
            'GRANTED',
            $actorUserId,
            null,
            $resourceId,
            "Granted DAC permissions to '{$targetUser['username']}' (R:{$canRead} W:{$canWrite} U:{$canUpdate} D:{$canDelete} DL:{$canDownload} S:{$canShare})."
        );
    }

    public function revokePermission(int $resourceId, int $targetUserId, int $actorUserId, bool $actorIsSuperAdmin = false): void
    {
        $resource = $this->db->fetchOne('SELECT * FROM resources WHERE id = ?', [$resourceId]);
        if ($resource === null) {
            throw new ValidationException('Resource not found.');
        }
        if (!$this->canManageShares($actorUserId, $resource, $actorIsSuperAdmin)) {
            throw new AuthorizationException('Not authorized to revoke DAC permissions on this resource.');
        }

        $this->db->execute('DELETE FROM resource_permissions WHERE resource_id = ? AND user_id = ?', [$resourceId, $targetUserId]);
        $this->audit->log('dac_permission_revoked', 'resource', 'revoke_share', 'GRANTED', $actorUserId, null, $resourceId, "Revoked DAC permissions for user ID {$targetUserId}.");
    }

    public function getResourceAcl(int $resourceId): array
    {
        return $this->db->fetchAll(
            'SELECT rp.*, u.username, u.full_name, ua.clearance_label, ua.clearance_level
             FROM resource_permissions rp
             JOIN users u ON u.id = rp.user_id
             LEFT JOIN user_attributes ua ON ua.user_id = u.id
             WHERE rp.resource_id = ?
             ORDER BY u.username ASC',
            [$resourceId]
        );
    }
}
