<?php
declare(strict_types=1);

namespace SecureGate\Services;

use SecureGate\Core\AuthorizationException;
use SecureGate\Core\Database;
use SecureGate\Core\ValidationException;
use SecureGate\Core\Validator;

/**
 * Layer 3A: Role-Based Access Control (RBAC) Service.
 */
class RbacService
{
    private Database $db;
    private AuditLogger $audit;

    public function __construct(Database $db, AuditLogger $audit)
    {
        $this->db = $db;
        $this->audit = $audit;
    }

    public function getUserRoles(int $userId): array
    {
        return $this->db->fetchAll(
            'SELECT r.* FROM roles r
             JOIN user_roles ur ON ur.role_id = r.id
             WHERE ur.user_id = ?
             ORDER BY r.hierarchy_level DESC',
            [$userId]
        );
    }

    public function getUserMaxHierarchy(int $userId): int
    {
        $row = $this->db->fetchOne(
            'SELECT COALESCE(MAX(r.hierarchy_level), 0) AS max_lvl
             FROM roles r
             JOIN user_roles ur ON ur.role_id = r.id
             WHERE ur.user_id = ?',
            [$userId]
        );
        return (int) ($row['max_lvl'] ?? 0);
    }

    public function isSuperAdmin(int $userId): bool
    {
        $row = $this->db->fetchOne(
            "SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
             WHERE ur.user_id = ? AND r.slug = 'super_admin' LIMIT 1",
            [$userId]
        );
        return $row !== null;
    }

    public function getEffectivePermissions(int $userId): array
    {
        return $this->db->fetchAll(
            'SELECT DISTINCT p.id, p.name, p.slug, p.module, p.description
             FROM permissions p
             JOIN role_permissions rp ON rp.permission_id = p.id
             JOIN user_roles ur ON ur.role_id = rp.role_id
             WHERE ur.user_id = ?
             ORDER BY p.module, p.slug',
            [$userId]
        );
    }

    public function getEffectivePermissionSlugs(int $userId): array
    {
        return array_column($this->getEffectivePermissions($userId), 'slug');
    }

    public function evaluate(int $userId, string $permissionSlug): array
    {
        $roles = $this->getUserRoles($userId);
        if (empty($roles)) {
            return [
                'allowed' => false,
                'roles'   => [],
                'reason'  => 'RBAC: No roles assigned to user.',
            ];
        }

        $slugs = $this->getEffectivePermissionSlugs($userId);
        $allowed = in_array($permissionSlug, $slugs, true);
        $roleNames = array_column($roles, 'name');

        return [
            'allowed' => $allowed,
            'roles'   => $roleNames,
            'reason'  => $allowed
                ? "RBAC: Permission '{$permissionSlug}' granted via role(s): " . implode(', ', $roleNames)
                : "RBAC: Role(s) [" . implode(', ', $roleNames) . "] lack required permission '{$permissionSlug}'.",
        ];
    }

    public function listRolesWithPermissions(): array
    {
        $roles = $this->db->fetchAll('SELECT * FROM roles ORDER BY hierarchy_level DESC');
        foreach ($roles as &$role) {
            $role['permissions'] = $this->db->fetchAll(
                'SELECT p.* FROM permissions p
                 JOIN role_permissions rp ON rp.permission_id = p.id
                 WHERE rp.role_id = ?
                 ORDER BY p.module, p.slug',
                [(int) $role['id']]
            );
        }
        return $roles;
    }

    public function listAllPermissions(): array
    {
        return $this->db->fetchAll('SELECT * FROM permissions ORDER BY module, slug');
    }

    public function createRole(string $name, string $slug, string $description, int $hierarchyLevel, int $actorUserId): int
    {
        $name = Validator::sanitizeText($name, 60);
        $slug = strtolower(preg_replace('/[^a-zA-Z0-9_]/', '_', trim($slug)) ?? '');
        $description = Validator::sanitizeText($description, 255);
        $hierarchyLevel = Validator::validateIntRange($hierarchyLevel, 1, 99, 'hierarchy level');

        if ($name === '' || $slug === '') {
            throw new ValidationException('Role name and slug are required.');
        }

        $actorHierarchy = $this->getUserMaxHierarchy($actorUserId);
        if (!$this->isSuperAdmin($actorUserId) && $hierarchyLevel >= $actorHierarchy) {
            $this->audit->log('privilege_escalation_blocked', 'admin', 'create_role', 'DENIED', $actorUserId, null, null, "Blocked creating role '{$slug}' with hierarchy {$hierarchyLevel} >= actor {$actorHierarchy}.", null, 'critical');
            throw new AuthorizationException('Privilege escalation blocked: cannot create a role equal or higher than your own authority.');
        }

        $this->db->execute(
            'INSERT INTO roles (name, slug, description, hierarchy_level, is_system) VALUES (?, ?, ?, ?, 0)',
            [$name, $slug, $description, $hierarchyLevel]
        );
        $roleId = $this->db->lastInsertId();
        $this->audit->log('role_created', 'admin', 'create_role', 'GRANTED', $actorUserId, null, null, "Created role '{$name}' ({$slug}, hierarchy {$hierarchyLevel}).", null, 'medium');
        return $roleId;
    }

    public function assignRoleToUser(int $targetUserId, int $roleId, int $actorUserId): void
    {
        $role = $this->db->fetchOne('SELECT * FROM roles WHERE id = ?', [$roleId]);
        if ($role === null) {
            throw new ValidationException('Role does not exist.');
        }

        $actorMax = $this->getUserMaxHierarchy($actorUserId);
        $targetRoleHierarchy = (int) $role['hierarchy_level'];

        if (!$this->isSuperAdmin($actorUserId) && $targetRoleHierarchy >= $actorMax) {
            $this->audit->log(
                'privilege_escalation_blocked',
                'admin',
                'assign_role',
                'DENIED',
                $actorUserId,
                null,
                null,
                "Blocked assigning role '{$role['slug']}' (lvl {$targetRoleHierarchy}) to user {$targetUserId}.",
                null,
                'critical'
            );
            $this->audit->createAlert($actorUserId, 'privilege_escalation_attempt', 'critical', 'Blocked Privilege Escalation Attempt', "Actor ID {$actorUserId} attempted to assign higher-privilege role '{$role['name']}'.");
            throw new AuthorizationException('Privilege escalation blocked: you cannot assign a role at or above your own level.');
        }

        $this->db->execute(
            'INSERT IGNORE INTO user_roles (user_id, role_id, assigned_by) VALUES (?, ?, ?)',
            [$targetUserId, $roleId, $actorUserId]
        );

        $this->audit->log(
            'privilege_change_role_assigned',
            'admin',
            'assign_role',
            'GRANTED',
            $actorUserId,
            null,
            null,
            "Assigned role '{$role['name']}' to user ID {$targetUserId}.",
            null,
            'medium'
        );
    }

    public function removeRoleFromUser(int $targetUserId, int $roleId, int $actorUserId): void
    {
        $role = $this->db->fetchOne('SELECT * FROM roles WHERE id = ?', [$roleId]);
        if ($role === null) {
            throw new ValidationException('Role not found.');
        }

        if ($targetUserId === $actorUserId && $role['slug'] === 'super_admin') {
            throw new AuthorizationException('Cannot remove your own Super Administrator role to prevent administrative lockout.');
        }

        $actorMax = $this->getUserMaxHierarchy($actorUserId);
        if (!$this->isSuperAdmin($actorUserId) && (int) $role['hierarchy_level'] >= $actorMax) {
            throw new AuthorizationException('Cannot revoke a role at or above your own privilege level.');
        }

        $this->db->execute('DELETE FROM user_roles WHERE user_id = ? AND role_id = ?', [$targetUserId, $roleId]);
        $this->audit->log('privilege_change_role_revoked', 'admin', 'revoke_role', 'GRANTED', $actorUserId, null, null, "Revoked role '{$role['name']}' from user ID {$targetUserId}.", null, 'medium');
    }

    public function setRolePermissions(int $roleId, array $permissionIds, int $actorUserId): void
    {
        $role = $this->db->fetchOne('SELECT * FROM roles WHERE id = ?', [$roleId]);
        if ($role === null) {
            throw new ValidationException('Role not found.');
        }

        $actorMax = $this->getUserMaxHierarchy($actorUserId);
        if (!$this->isSuperAdmin($actorUserId) && (int) $role['hierarchy_level'] >= $actorMax) {
            throw new AuthorizationException('Cannot modify permissions of a role at or above your own hierarchy level.');
        }

        $this->db->beginTransaction();
        try {
            $this->db->execute('DELETE FROM role_permissions WHERE role_id = ?', [$roleId]);
            foreach ($permissionIds as $pid) {
                $pid = (int) $pid;
                if ($pid > 0) {
                    $this->db->execute('INSERT IGNORE INTO role_permissions (role_id, permission_id) VALUES (?, ?)', [$roleId, $pid]);
                }
            }
            $this->db->commit();
        } catch (\Throwable $e) {
            $this->db->rollBack();
            throw $e;
        }

        $this->audit->log('role_permissions_updated', 'admin', 'update_role_permissions', 'GRANTED', $actorUserId, null, null, "Updated permissions for role '{$role['name']}'.", null, 'medium');
    }
}
