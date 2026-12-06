<?php
declare(strict_types=1);

namespace SecureGate\Services;

use SecureGate\Core\AuthorizationException;
use SecureGate\Core\Database;
use SecureGate\Core\SessionManager;

/**
 * Layer 3: Centralized Deny-by-Default Authorization Engine.
 * Evaluates all 8 mandatory security checks across Authentication, MFA,
 * RBAC, ABAC, DAC, MAC, Explicit Deny rules, and Security Context.
 */
class AuthorizationEngine
{
    private const ACTION_PERMISSION_MAP = [
        'read'                  => 'resource.read',
        'create'                => 'resource.create',
        'write'                 => 'resource.update',
        'update'                => 'resource.update',
        'delete'                => 'resource.delete',
        'download'              => 'resource.download',
        'share'                 => 'resource.share',
        'user.view'             => 'user.view',
        'user.manage'           => 'user.manage',
        'role.manage'           => 'role.manage',
        'policy.view'           => 'policy.view',
        'policy.manage'         => 'policy.manage',
        'classification.manage' => 'classification.manage',
        'audit.view'            => 'audit.view',
        'alert.manage'          => 'alert.manage',
        'system.settings'       => 'system.settings',
        'test.run'              => 'test.run',
    ];

    private const MFA_SENSITIVE_ACTIONS = [
        'user.manage',
        'role.manage',
        'policy.manage',
        'classification.manage',
        'system.settings',
    ];

    private Database $db;
    private SessionManager $session;
    private RbacService $rbac;
    private AbacService $abac;
    private DacService $dac;
    private MacService $mac;
    private AuditLogger $audit;
    private array $secConfig;

    public function __construct(
        Database $db,
        SessionManager $session,
        RbacService $rbac,
        AbacService $abac,
        DacService $dac,
        MacService $mac,
        AuditLogger $audit,
        array $secConfig
    ) {
        $this->db = $db;
        $this->session = $session;
        $this->rbac = $rbac;
        $this->abac = $abac;
        $this->dac = $dac;
        $this->mac = $mac;
        $this->audit = $audit;
        $this->secConfig = $secConfig;
    }

    /**
     * Evaluate an access decision without throwing.
     *
     * @param int|null $userId Subject user ID (defaults to current session user)
     * @param string $action Action being requested
     * @param array|null $resource Resource row or simulated resource attributes (null for non-resource actions)
     * @param array|null $overrideEnv Optional environment overrides for test scenarios
     * @param bool $logDecision Whether to persist decision into audit_logs
     */
    public function evaluate(
        ?int $userId,
        string $action,
        ?array $resource = null,
        ?array $overrideEnv = null,
        bool $logDecision = true
    ): array {
        $actionNorm = strtolower(trim($action));
        $timestamp = gmdate('c');
        $resourceId = isset($resource['id']) ? (int) $resource['id'] : null;

        $env = $overrideEnv !== null
            ? array_merge($this->session->getEnvironmentContext(), $overrideEnv)
            : $this->session->getEnvironmentContext();

        $checks = [];
        $denialReasons = [];

        // 1. Is the user authenticated?
        $user = $userId !== null ? $this->db->fetchOne('SELECT * FROM users WHERE id = ?', [$userId]) : null;
        $isAuthenticated = ($user !== null) && (bool) ($env['authenticated'] ?? false) && ($user['status'] === 'active');
        $checks[] = [
            'step'   => 1,
            'name'   => 'Authentication',
            'status' => $isAuthenticated ? 'PASS' : 'FAIL',
            'detail' => $isAuthenticated
                ? "Authenticated active user '{$user['username']}'."
                : 'User is not authenticated or account is not active.',
        ];
        if (!$isAuthenticated) {
            $denialReasons[] = 'Authentication required: session is unauthenticated or account inactive.';
        }

        // Load subject attributes & MFA state if user exists
        $subjectAttrs = $userId !== null
            ? ($this->db->fetchOne('SELECT * FROM user_attributes WHERE user_id = ?', [$userId]) ?? [])
            : [];
        $mfaRow = $userId !== null
            ? ($this->db->fetchOne('SELECT * FROM mfa_settings WHERE user_id = ?', [$userId]) ?? [])
            : [];

        // 2. Is MFA completed when required?
        $mfaVerified = (bool) ($env['mfa_verified'] ?? false);
        $mfaRequiredReason = $this->determineMfaRequirement($userId, $actionNorm, $resource, $mfaRow);
        $mfaPassed = ($mfaRequiredReason === null) || $mfaVerified;
        $checks[] = [
            'step'   => 2,
            'name'   => 'MFA Verification',
            'status' => $mfaPassed ? 'PASS' : 'FAIL',
            'detail' => $mfaPassed
                ? ($mfaRequiredReason === null ? 'MFA not mandatory for this action.' : 'MFA verified for current session.')
                : "MFA verification required ({$mfaRequiredReason}).",
        ];
        if (!$mfaPassed) {
            $denialReasons[] = "MFA verification required: {$mfaRequiredReason}.";
        }

        // 3. Does the user's role permit the action (RBAC)?
        $permSlug = self::ACTION_PERMISSION_MAP[$actionNorm] ?? $actionNorm;
        $rbacResult = $userId !== null
            ? $this->rbac->evaluate($userId, $permSlug)
            : ['allowed' => false, 'reason' => 'RBAC: No subject identity.'];
        $checks[] = [
            'step'   => 3,
            'name'   => 'RBAC (Role Permissions)',
            'status' => $rbacResult['allowed'] ? 'PASS' : 'FAIL',
            'detail' => $rbacResult['reason'],
        ];
        if (!$rbacResult['allowed']) {
            $denialReasons[] = $rbacResult['reason'];
        }

        // Prepare resource attributes including extended attributes if DB resource
        $resourceAttrs = $resource;
        if ($resource !== null && isset($resource['id'])) {
            $extRows = $this->db->fetchAll('SELECT attr_key, attr_value FROM resource_attributes WHERE resource_id = ?', [(int) $resource['id']]);
            $custom = [];
            foreach ($extRows as $er) {
                $custom[$er['attr_key']] = $er['attr_value'];
            }
            $resourceAttrs['custom_attributes'] = $custom;
        }

        // 4. Do ABAC conditions satisfy policy? (Also captures Explicit DENY in Check 7)
        $abacResult = $this->abac->evaluate($subjectAttrs, $resourceAttrs, $actionNorm, $env);
        $abacPassed = $abacResult['allowed'] && !$abacResult['explicit_deny'];
        // Check if matched ABAC policy itself requires MFA
        if ($abacResult['allowed'] && !empty($abacResult['require_mfa']) && !$mfaVerified) {
            $abacPassed = false;
            $denialReasons[] = "ABAC policy '{$abacResult['matched_policy']['name']}' mandates MFA verification.";
        }
        $checks[] = [
            'step'   => 4,
            'name'   => 'ABAC (Attribute Policy)',
            'status' => $abacPassed ? 'PASS' : 'FAIL',
            'detail' => $abacResult['reason'],
        ];
        if (!$abacPassed && !$abacResult['explicit_deny']) {
            $denialReasons[] = $abacResult['reason'];
        }

        // 5. Does DAC permit access to the resource?
        $resourceActions = ['read', 'write', 'update', 'delete', 'download', 'share'];
        if ($resource !== null && in_array($actionNorm, $resourceActions, true) && isset($resource['id'])) {
            $dacResult = $userId !== null
                ? $this->dac->evaluate($userId, $resource, $actionNorm)
                : ['allowed' => false, 'reason' => 'DAC: No user identity.'];
            $checks[] = [
                'step'   => 5,
                'name'   => 'DAC (Ownership & ACL)',
                'status' => $dacResult['allowed'] ? 'PASS' : 'FAIL',
                'detail' => $dacResult['reason'],
            ];
            if (!$dacResult['allowed']) {
                $denialReasons[] = $dacResult['reason'];
            }
        } else {
            $checks[] = [
                'step'   => 5,
                'name'   => 'DAC (Ownership & ACL)',
                'status' => 'N/A',
                'detail' => $actionNorm === 'create' ? 'Creating a new resource assigns initial ownership to creator.' : 'Non-resource administrative action.',
            ];
        }

        // 6. Does MAC permit access based on clearance and classification?
        if ($resource !== null && isset($resource['classification_level'])) {
            $userClearance = (int) ($subjectAttrs['clearance_level'] ?? 1);
            $resClass = (int) $resource['classification_level'];
            $allowWriteDown = $userId !== null && ($this->rbac->isSuperAdmin($userId) || in_array('classification.manage', $this->rbac->getEffectivePermissionSlugs($userId), true));
            $macResult = $this->mac->evaluate($userClearance, $resClass, $actionNorm, $allowWriteDown);
            $checks[] = [
                'step'   => 6,
                'name'   => 'MAC (Clearance Hierarchy)',
                'status' => $macResult['allowed'] ? 'PASS' : 'FAIL',
                'detail' => $macResult['reason'],
            ];
            if (!$macResult['allowed']) {
                $denialReasons[] = $macResult['reason'];
            }
        } else {
            $checks[] = [
                'step'   => 6,
                'name'   => 'MAC (Clearance Hierarchy)',
                'status' => 'N/A',
                'detail' => 'No mandatory resource classification involved.',
            ];
        }

        // 7. Are there any explicit deny rules?
        $resourceLocked = !empty($resource['is_locked']);
        $explicitDeny = (bool) ($abacResult['explicit_deny'] ?? false) || $resourceLocked;
        $explicitDenyDetail = 'No explicit deny rules triggered.';
        if ($abacResult['explicit_deny']) {
            $explicitDenyDetail = $abacResult['reason'];
            $denialReasons[] = $abacResult['reason'];
        } elseif ($resourceLocked) {
            $explicitDenyDetail = 'Resource is administratively locked against access.';
            $denialReasons[] = $explicitDenyDetail;
        }
        $checks[] = [
            'step'   => 7,
            'name'   => 'Explicit Deny Rules',
            'status' => !$explicitDeny ? 'PASS' : 'FAIL',
            'detail' => $explicitDenyDetail,
        ];

        // 8. Is the request valid under the current security context?
        $employment = (string) ($subjectAttrs['employment_status'] ?? 'full_time');
        $contextValid = $isAuthenticated && ($employment !== 'terminated');
        $contextDetail = $contextValid
            ? "Security context valid (network={$env['network_type']}, trusted=" . (($env['device_trusted'] ?? false) ? 'yes' : 'no') . ", employment={$employment})."
            : 'Invalid security context (unauthenticated or terminated employment status).';
        $checks[] = [
            'step'   => 8,
            'name'   => 'Security Context Validation',
            'status' => $contextValid ? 'PASS' : 'FAIL',
            'detail' => $contextDetail,
        ];
        if (!$contextValid) {
            $denialReasons[] = $contextDetail;
        }

        // Deny-by-Default Final Verdict: ALL non-N/A checks must PASS
        $allPassed = true;
        foreach ($checks as $chk) {
            if ($chk['status'] === 'FAIL') {
                $allPassed = false;
                break;
            }
        }

        $decision = $allPassed ? 'GRANTED' : 'DENIED';
        $primaryReason = $allPassed
            ? 'All mandatory security layers satisfied.'
            : ($denialReasons[0] ?? 'Access denied by default security policy.');

        if ($logDecision) {
            $summaryText = implode(' | ', array_map(
                static fn(array $c): string => "L{$c['step']} {$c['name']}: {$c['status']}",
                $checks
            ));
            $this->audit->log(
                $allPassed ? 'access_granted' : 'access_denied',
                'authz',
                $actionNorm,
                $decision,
                $userId,
                $user['username'] ?? null,
                $resourceId,
                $primaryReason,
                $summaryText,
                $allPassed ? 'low' : 'medium'
            );
        }

        return [
            'decision'       => $decision,
            'allowed'        => $allPassed,
            'reason'         => $primaryReason,
            'all_reasons'    => array_values(array_unique($denialReasons)),
            'policy_summary' => $checks,
            'timestamp'      => $timestamp,
            'user_id'        => $userId,
            'resource_id'    => $resourceId,
            'action'         => $actionNorm,
        ];
    }

    /**
     * Enforce authorization and throw AuthorizationException if denied.
     */
    public function authorizeOrFail(?int $userId, string $action, ?array $resource = null, ?array $overrideEnv = null): array
    {
        $result = $this->evaluate($userId, $action, $resource, $overrideEnv, true);
        if (!$result['allowed']) {
            throw new AuthorizationException($result['reason'], 403);
        }
        return $result;
    }

    private function determineMfaRequirement(?int $userId, string $action, ?array $resource, array $mfaRow): ?string
    {
        if ($userId === null) {
            return 'unauthenticated session';
        }
        if (!empty($mfaRow['is_enabled']) || !empty($mfaRow['is_required'])) {
            return 'account MFA policy';
        }
        if (in_array($action, self::MFA_SENSITIVE_ACTIONS, true)) {
            return 'sensitive administrative action';
        }

        $reqAdmins = $this->getSetting('require_mfa_for_admins', '1') === '1';
        if ($reqAdmins) {
            $roles = $this->rbac->getUserRoles($userId);
            foreach ($roles as $r) {
                if (in_array($r['slug'], ['super_admin', 'security_admin'], true)) {
                    return 'administrator MFA policy';
                }
            }
        }

        $reqSensitive = $this->getSetting('require_mfa_for_sensitive', '1') === '1';
        if ($reqSensitive && $resource !== null && ((int) ($resource['classification_level'] ?? 1)) >= 3) {
            return 'Confidential+ resource classification requires MFA';
        }

        return null;
    }

    private function getSetting(string $key, string $default): string
    {
        $row = $this->db->fetchOne('SELECT setting_value FROM system_settings WHERE setting_key = ?', [$key]);
        return $row !== null ? (string) $row['setting_value'] : $default;
    }
}
