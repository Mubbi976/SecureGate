<?php
declare(strict_types=1);

namespace SecureGate\Services;

use SecureGate\Core\Database;
use SecureGate\Core\ValidationException;
use SecureGate\Core\Validator;

/**
 * Layer 3B: Attribute-Based Access Control (ABAC) Policy Engine.
 * Evaluates Subject, Resource, Action, and Environment attributes.
 */
class AbacService
{
    private Database $db;
    private AuditLogger $audit;

    public function __construct(Database $db, AuditLogger $audit)
    {
        $this->db = $db;
        $this->audit = $audit;
    }

    public function listPolicies(): array
    {
        $policies = $this->db->fetchAll('SELECT * FROM access_policies ORDER BY priority ASC, id ASC');
        foreach ($policies as &$p) {
            $p['conditions'] = $this->db->fetchAll(
                'SELECT * FROM policy_conditions WHERE policy_id = ? ORDER BY id ASC',
                [(int) $p['id']]
            );
        }
        return $policies;
    }

    public function evaluate(array $subjectAttrs, ?array $resourceAttrs, string $action, array $envAttrs): array
    {
        $policies = $this->listPolicies();
        $actionNorm = strtolower($action);

        $matchedAllow = null;
        $evaluatedSummary = [];

        foreach ($policies as $policy) {
            if (!(bool) $policy['is_active']) {
                continue;
            }

            if (!$this->actionMatches((string) $policy['action_scope'], $actionNorm)) {
                continue;
            }

            // If there is no resource context, skip policies that require resource attributes
            $hasResourceConditions = false;
            foreach ($policy['conditions'] as $cond) {
                if ($cond['category'] === 'resource') {
                    $hasResourceConditions = true;
                    break;
                }
            }
            if ($resourceAttrs === null && $hasResourceConditions) {
                continue;
            }

            $allMatch = true;
            $conditionNotes = [];
            foreach ($policy['conditions'] as $cond) {
                $actual = $this->resolveAttributeValue(
                    (string) $cond['category'],
                    (string) $cond['attribute_name'],
                    $subjectAttrs,
                    $resourceAttrs ?? [],
                    $actionNorm,
                    $envAttrs
                );
                $pass = $this->compare($actual, (string) $cond['operator'], (string) $cond['attribute_value']);
                $conditionNotes[] = "{$cond['category']}.{$cond['attribute_name']} {$cond['operator']} {$cond['attribute_value']}=" . ($pass ? 'T' : 'F');
                if (!$pass) {
                    $allMatch = false;
                    break;
                }
            }

            $evaluatedSummary[] = $policy['name'] . ' [' . $policy['effect'] . ']: ' . ($allMatch ? 'MATCHED' : 'NOT_MATCHED');

            if ($allMatch) {
                if ($policy['effect'] === 'DENY') {
                    return [
                        'allowed'        => false,
                        'explicit_deny'  => true,
                        'require_mfa'    => false,
                        'matched_policy' => $policy,
                        'summary'        => $evaluatedSummary,
                        'reason'         => "ABAC Explicit DENY policy triggered: '{$policy['name']}' ({$policy['description']}).",
                    ];
                }

                if ($matchedAllow === null) {
                    $matchedAllow = $policy;
                }
            }
        }

        if ($matchedAllow !== null) {
            return [
                'allowed'        => true,
                'explicit_deny'  => false,
                'require_mfa'    => (bool) $matchedAllow['require_mfa'],
                'matched_policy' => $matchedAllow,
                'summary'        => $evaluatedSummary,
                'reason'         => "ABAC ALLOW policy matched: '{$matchedAllow['name']}'.",
            ];
        }

        return [
            'allowed'        => false,
            'explicit_deny'  => false,
            'require_mfa'    => false,
            'matched_policy' => null,
            'summary'        => $evaluatedSummary,
            'reason'         => 'ABAC: No active ALLOW policy matched current subject/resource/environment attributes (deny-by-default).',
        ];
    }

    public function createPolicy(array $policyData, array $conditions, int $actorUserId): int
    {
        $name = Validator::sanitizeText((string) ($policyData['name'] ?? ''), 120);
        $description = Validator::sanitizeText((string) ($policyData['description'] ?? ''), 255);
        $effect = Validator::validateEnum((string) ($policyData['effect'] ?? 'ALLOW'), ['ALLOW', 'DENY'], 'effect');
        $priority = Validator::validateIntRange($policyData['priority'] ?? 100, 1, 9999, 'priority');
        $actionScope = Validator::sanitizeText((string) ($policyData['action_scope'] ?? '*'), 80);
        $requireMfa = !empty($policyData['require_mfa']) ? 1 : 0;

        if ($name === '' || empty($conditions)) {
            throw new ValidationException('Policy name and at least one condition are required.');
        }

        $this->db->beginTransaction();
        try {
            $this->db->execute(
                'INSERT INTO access_policies (name, description, effect, priority, action_scope, require_mfa, is_active, created_by)
                 VALUES (?, ?, ?, ?, ?, ?, 1, ?)',
                [$name, $description, $effect, $priority, $actionScope ?: '*', $requireMfa, $actorUserId]
            );
            $policyId = $this->db->lastInsertId();

            foreach ($conditions as $cond) {
                $cat = Validator::validateEnum((string) ($cond['category'] ?? ''), ['subject', 'resource', 'action', 'environment'], 'category');
                $attr = Validator::sanitizeText((string) ($cond['attribute_name'] ?? ''), 60);
                $op = Validator::validateEnum((string) ($cond['operator'] ?? 'eq'), ['eq', 'neq', 'gte', 'lte', 'gt', 'lt', 'in', 'not_in', 'contains'], 'operator');
                $val = Validator::sanitizeText((string) ($cond['attribute_value'] ?? ''), 255);
                if ($attr === '' || $val === '') {
                    throw new ValidationException('Each policy condition requires an attribute name and value.');
                }
                $this->db->execute(
                    'INSERT INTO policy_conditions (policy_id, category, attribute_name, operator, attribute_value)
                     VALUES (?, ?, ?, ?, ?)',
                    [$policyId, $cat, $attr, $op, $val]
                );
            }
            $this->db->commit();
        } catch (\Throwable $e) {
            $this->db->rollBack();
            throw $e;
        }

        $this->audit->log('abac_policy_created', 'policy', 'create_policy', 'GRANTED', $actorUserId, null, null, "Created ABAC {$effect} policy '{$name}'.", null, 'medium');
        return $policyId;
    }

    public function togglePolicy(int $policyId, bool $active, int $actorUserId): void
    {
        $this->db->execute('UPDATE access_policies SET is_active = ? WHERE id = ?', [$active ? 1 : 0, $policyId]);
        $this->audit->log('abac_policy_toggled', 'policy', 'toggle_policy', 'GRANTED', $actorUserId, null, null, ($active ? 'Enabled' : 'Disabled') . " ABAC policy ID {$policyId}.", null, 'medium');
    }

    public function deletePolicy(int $policyId, int $actorUserId): void
    {
        $this->db->execute('DELETE FROM access_policies WHERE id = ?', [$policyId]);
        $this->audit->log('abac_policy_deleted', 'policy', 'delete_policy', 'GRANTED', $actorUserId, null, null, "Deleted ABAC policy ID {$policyId}.", null, 'high');
    }

    private function actionMatches(string $scope, string $action): bool
    {
        $scope = trim(strtolower($scope));
        if ($scope === '' || $scope === '*') {
            return true;
        }
        $allowedActions = array_map('trim', explode(',', $scope));
        return in_array($action, $allowedActions, true);
    }

    private function resolveAttributeValue(
        string $category,
        string $attrName,
        array $subject,
        array $resource,
        string $action,
        array $env
    ): mixed {
        return match ($category) {
            'subject'     => $subject[$attrName] ?? null,
            'resource'    => $resource[$attrName] ?? ($resource['custom_attributes'][$attrName] ?? null),
            'action'      => ($attrName === 'name' || $attrName === 'action') ? $action : null,
            'environment' => $this->normalizeEnvValue($attrName, $env),
            default       => null,
        };
    }

    private function normalizeEnvValue(string $attrName, array $env): mixed
    {
        if (!array_key_exists($attrName, $env)) {
            return null;
        }
        $val = $env[$attrName];
        if (is_bool($val)) {
            return $val ? '1' : '0';
        }
        return $val;
    }

    private function compare(mixed $actual, string $operator, string $expected): bool
    {
        if ($actual === null) {
            return false;
        }

        $actualStr = is_bool($actual) ? ($actual ? '1' : '0') : strtolower(trim((string) $actual));
        $expectedStr = strtolower(trim($expected));

        return match ($operator) {
            'eq'       => $actualStr === $expectedStr,
            'neq'      => $actualStr !== $expectedStr,
            'gt'       => is_numeric($actual) && is_numeric($expected) && ((float) $actual > (float) $expected),
            'gte'      => is_numeric($actual) && is_numeric($expected) && ((float) $actual >= (float) $expected),
            'lt'       => is_numeric($actual) && is_numeric($expected) && ((float) $actual < (float) $expected),
            'lte'      => is_numeric($actual) && is_numeric($expected) && ((float) $actual <= (float) $expected),
            'in'       => in_array($actualStr, array_map('trim', explode(',', $expectedStr)), true),
            'not_in'   => !in_array($actualStr, array_map('trim', explode(',', $expectedStr)), true),
            'contains' => str_contains($actualStr, $expectedStr),
            default    => false,
        };
    }
}
