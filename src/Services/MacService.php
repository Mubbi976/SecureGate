<?php
declare(strict_types=1);

namespace SecureGate\Services;

use SecureGate\Core\AuthorizationException;
use SecureGate\Core\Database;
use SecureGate\Core\ValidationException;

/**
 * Layer 3D: Mandatory Access Control (MAC) Service.
 * Implements 5-level security hierarchy with Bell-LaPadula simplified confidentiality:
 *   - No Read Up: subject.clearance >= resource.classification
 *   - No Write Down: subject.clearance <= resource.classification (unless explicit write-down policy permits)
 */
class MacService
{
    public const LEVELS = [
        1 => 'Public',
        2 => 'Internal',
        3 => 'Confidential',
        4 => 'Secret',
        5 => 'Top Secret',
    ];

    private Database $db;
    private AuditLogger $audit;
    private array $classifications;

    public function __construct(Database $db, AuditLogger $audit, array $classifications = [])
    {
        $this->db = $db;
        $this->audit = $audit;
        $this->classifications = !empty($classifications) ? $classifications : self::LEVELS;
    }

    public function getLabel(int $level): string
    {
        return $this->classifications[$level] ?? 'Unknown';
    }

    public function evaluate(
        int $userClearanceLevel,
        int $resourceClassificationLevel,
        string $action,
        bool $allowWriteDownPolicy = false
    ): array {
        $action = strtolower($action);
        $userLabel = $this->getLabel($userClearanceLevel);
        $resLabel = $this->getLabel($resourceClassificationLevel);

        // Rule 1: No Read Up (applies to read, download, share, and also prevents blind modification above clearance)
        if ($userClearanceLevel < $resourceClassificationLevel) {
            return [
                'allowed' => false,
                'rule'    => 'no_read_up',
                'reason'  => "MAC Denied (No Read Up): User clearance '{$userLabel}' (L{$userClearanceLevel}) is insufficient for '{$resLabel}' (L{$resourceClassificationLevel}) resource.",
            ];
        }

        // Rule 2: No Write Down (applies to write, update, delete on lower-classified objects)
        $writeActions = ['write', 'update', 'delete'];
        if (in_array($action, $writeActions, true) && $userClearanceLevel > $resourceClassificationLevel) {
            if ($allowWriteDownPolicy) {
                return [
                    'allowed' => true,
                    'rule'    => 'explicit_write_down_policy',
                    'reason'  => "MAC Permitted via Explicit Policy: Authorized write-down from '{$userLabel}' (L{$userClearanceLevel}) to '{$resLabel}' (L{$resourceClassificationLevel}).",
                ];
            }

            return [
                'allowed' => false,
                'rule'    => 'no_write_down',
                'reason'  => "MAC Denied (No Write Down): Subject with '{$userLabel}' (L{$userClearanceLevel}) clearance cannot {$action} a lower '{$resLabel}' (L{$resourceClassificationLevel}) resource without an explicit declassification policy.",
            ];
        }

        return [
            'allowed' => true,
            'rule'    => 'clearance_satisfied',
            'reason'  => "MAC Permitted: User clearance '{$userLabel}' (L{$userClearanceLevel}) satisfies '{$resLabel}' (L{$resourceClassificationLevel}) for '{$action}'.",
        ];
    }

    public function setResourceClassification(int $resourceId, int $newLevel, int $actorUserId, bool $hasClassificationManagePermission): void
    {
        if (!$hasClassificationManagePermission) {
            $this->audit->log('mac_classification_tamper_blocked', 'admin', 'set_classification', 'DENIED', $actorUserId, null, $resourceId, 'Resource owner or unauthorized user attempted to alter mandatory classification.', null, 'critical');
            throw new AuthorizationException('MAC Protection: Only authorized administrators can modify mandatory resource classifications.');
        }

        if (!isset($this->classifications[$newLevel])) {
            throw new ValidationException('Invalid classification level.');
        }

        $label = $this->getLabel($newLevel);
        $this->db->execute(
            'UPDATE resources SET classification_level = ?, classification_label = ? WHERE id = ?',
            [$newLevel, $label, $resourceId]
        );

        $this->audit->log('mac_classification_updated', 'admin', 'set_classification', 'GRANTED', $actorUserId, null, $resourceId, "Updated mandatory classification to '{$label}' (Level {$newLevel}).", null, 'medium');
    }

    public function setUserClearance(int $targetUserId, int $newLevel, int $actorUserId, bool $hasManageUsersPermission): void
    {
        if (!$hasManageUsersPermission) {
            throw new AuthorizationException('Insufficient privileges to update user security clearance.');
        }
        if (!isset($this->classifications[$newLevel])) {
            throw new ValidationException('Invalid clearance level.');
        }
        $label = $this->getLabel($newLevel);
        $this->db->execute(
            'UPDATE user_attributes SET clearance_level = ?, clearance_label = ? WHERE user_id = ?',
            [$newLevel, $label, $targetUserId]
        );
        $this->audit->log('privilege_change_clearance_updated', 'admin', 'set_clearance', 'GRANTED', $actorUserId, null, null, "Updated user ID {$targetUserId} clearance to '{$label}' (Level {$newLevel}).", null, 'high');
    }
}
