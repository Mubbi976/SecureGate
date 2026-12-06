-- ============================================================================
-- SecureGate: Demonstration Seed Data
-- Note: Run `php database/setup.php` after schema/seed import to compute
--       Argon2id/Bcrypt password hashes and AES-256-GCM encrypted MFA secrets.
-- ============================================================================

USE `securegate`;

-- 1. Roles
INSERT INTO `roles` (`id`, `name`, `slug`, `description`, `hierarchy_level`, `is_system`) VALUES
(1, 'Super Administrator', 'super_admin', 'Full system control over users, roles, policies, classifications, and audit configuration.', 100, 1),
(2, 'Security Administrator', 'security_admin', 'Manages security policies, MAC classifications, MFA enforcement, and audit monitoring.', 80, 1),
(3, 'Manager', 'manager', 'Departmental manager with team resource oversight and discretionary sharing rights.', 60, 1),
(4, 'Researcher', 'researcher', 'Accesses approved research datasets and Confidential/Secret research documents.', 40, 1),
(5, 'Employee', 'employee', 'Standard staff member accessing Internal and owned organizational resources.', 20, 1),
(6, 'Guest', 'guest', 'Restricted external user limited to explicitly permitted Public resources.', 10, 1)
ON DUPLICATE KEY UPDATE `description` = VALUES(`description`), `hierarchy_level` = VALUES(`hierarchy_level`);

-- 2. Permissions
INSERT INTO `permissions` (`id`, `name`, `slug`, `module`, `description`) VALUES
(1,  'Read Resources',         'resource.read',         'resources',      'View resource metadata and contents'),
(2,  'Create Resources',       'resource.create',       'resources',      'Create new documents, reports, or upload files'),
(3,  'Update Resources',       'resource.update',       'resources',      'Modify existing resource contents'),
(4,  'Delete Resources',       'resource.delete',       'resources',      'Delete owned or authorized resources'),
(5,  'Download Resources',     'resource.download',     'resources',      'Download protected resource files'),
(6,  'Share Resources (DAC)',  'resource.share',        'resources',      'Grant or revoke discretionary access on owned resources'),
(7,  'View Users',             'user.view',             'access_control', 'View user directory and clearance attributes'),
(8,  'Manage Users',           'user.manage',           'access_control', 'Create, lock, unlock, and update user accounts and attributes'),
(9,  'Manage Roles',           'role.manage',           'access_control', 'Create roles, assign roles, and edit role permissions'),
(10, 'View ABAC Policies',     'policy.view',           'policies',       'Inspect active ABAC and deny policies'),
(11, 'Manage ABAC Policies',   'policy.manage',         'policies',       'Create, modify, enable, or disable ABAC policies'),
(12, 'Manage Classifications', 'classification.manage', 'mac',            'Assign or change mandatory security classifications on resources'),
(13, 'View Audit Logs',        'audit.view',            'audit',          'View security audit logs and monitoring metrics'),
(14, 'Manage Security Alerts', 'alert.manage',          'audit',          'Acknowledge and resolve suspicious activity alerts'),
(15, 'Manage System Settings', 'system.settings',       'system',         'Modify global MFA, lockout, registration, and session settings'),
(16, 'Run Security Tests',     'test.run',              'testing',        'Execute interactive demonstration scenarios')
ON DUPLICATE KEY UPDATE `name` = VALUES(`name`), `description` = VALUES(`description`);

-- 3. Role-Permission Matrix
INSERT IGNORE INTO `role_permissions` (`role_id`, `permission_id`) VALUES
-- Super Administrator (all 16 permissions)
(1,1),(1,2),(1,3),(1,4),(1,5),(1,6),(1,7),(1,8),(1,9),(1,10),(1,11),(1,12),(1,13),(1,14),(1,15),(1,16),
-- Security Administrator (security, policies, classifications, audit, alerts, read/create)
(2,1),(2,2),(2,3),(2,5),(2,6),(2,7),(2,10),(2,11),(2,12),(2,13),(2,14),(2,16),
-- Manager
(3,1),(3,2),(3,3),(3,5),(3,6),(3,7),(3,10),(3,16),
-- Researcher
(4,1),(4,2),(4,3),(4,5),(4,6),(4,16),
-- Employee
(5,1),(5,2),(5,3),(5,5),(5,16),
-- Guest
(6,1),(6,16);

-- 4. Demonstration Users (password hashes populated/updated by database/setup.php)
INSERT INTO `users` (`id`, `username`, `email`, `full_name`, `password_hash`, `status`) VALUES
(1, 'superadmin',  'alice.chen@securegate.local',   'Alice Chen (CISO)',       '__SETUP_REQUIRED__', 'active'),
(2, 'secadmin',    'marcus.vance@securegate.local', 'Marcus Vance (IAM Admin)', '__SETUP_REQUIRED__', 'active'),
(3, 'mgr_ops',     'priya.nair@securegate.local',   'Priya Nair (Ops Mgr)',    '__SETUP_REQUIRED__', 'active'),
(4, 'researcher1', 'dr.elena@securegate.local',     'Dr. Elena Rostova',       '__SETUP_REQUIRED__', 'active'),
(5, 'researcher2', 'leo.park@securegate.local',     'Leo Park (Analyst)',      '__SETUP_REQUIRED__', 'active'),
(6, 'employee1',   'sam.miller@securegate.local',   'Sam Miller (Engineer)',   '__SETUP_REQUIRED__', 'active'),
(7, 'guest1',      'jordan.guest@partner.local',    'Jordan Blake (Guest)',    '__SETUP_REQUIRED__', 'active')
ON DUPLICATE KEY UPDATE `full_name` = VALUES(`full_name`);

-- 5. User Role Assignments
INSERT IGNORE INTO `user_roles` (`user_id`, `role_id`, `assigned_by`) VALUES
(1, 1, 1), -- superadmin -> Super Administrator
(2, 2, 1), -- secadmin -> Security Administrator
(3, 3, 1), -- mgr_ops -> Manager
(4, 4, 1), -- researcher1 -> Researcher
(5, 4, 1), -- researcher2 -> Researcher
(6, 5, 1), -- employee1 -> Employee
(7, 6, 1); -- guest1 -> Guest

-- 6. User Attributes (Subject Attributes & MAC Clearance)
INSERT INTO `user_attributes` (`user_id`, `department`, `designation`, `clearance_level`, `clearance_label`, `employment_status`) VALUES
(1, 'Security',    'Chief Information Security Officer', 5, 'Top Secret',   'full_time'),
(2, 'Security',    'IAM Security Architect',             4, 'Secret',       'full_time'),
(3, 'Operations',  'Operations Manager',                 3, 'Confidential', 'full_time'),
(4, 'Research',    'Lead Cryptography Researcher',       4, 'Secret',       'full_time'),
(5, 'Research',    'Junior Security Researcher',         3, 'Confidential', 'full_time'),
(6, 'Engineering', 'Software Engineer',                  2, 'Internal',     'full_time'),
(7, 'External',    'External Observer',                  1, 'Public',       'contractor')
ON DUPLICATE KEY UPDATE
  `department` = VALUES(`department`),
  `designation` = VALUES(`designation`),
  `clearance_level` = VALUES(`clearance_level`),
  `clearance_label` = VALUES(`clearance_label`);

-- 7. MFA Settings defaults (secrets populated by database/setup.php)
INSERT INTO `mfa_settings` (`user_id`, `is_enabled`, `is_required`) VALUES
(1, 1, 1),
(2, 1, 1),
(3, 1, 0),
(4, 1, 0),
(5, 0, 0),
(6, 0, 0),
(7, 0, 0)
ON DUPLICATE KEY UPDATE `is_required` = VALUES(`is_required`);

-- 8. Protected Resources across all 5 MAC Classifications
INSERT INTO `resources` (`id`, `uuid`, `title`, `description`, `resource_type`, `content`, `owner_id`, `department`, `classification_level`, `classification_label`, `sensitivity_level`) VALUES
(1, '11111111-1111-4111-8111-111111111101', 'Public Security Advisory 2026', 'Published security bulletin available to all authenticated users including guests.', 'document', 'SecureGate Security Bulletin 2026-01: Enable TOTP Multi-Factor Authentication and keep workstations patched.', 2, 'General', 1, 'Public', 'low'),
(2, '11111111-1111-4111-8111-111111111102', 'Engineering Secure Coding Standard', 'Internal engineering guidelines for PDO prepared statements, CSRF tokens, and Argon2id hashing.', 'document', 'Internal Standard v2.4: All SQL queries must use parameterized PDO statements. Output must be HTML-escaped with htmlspecialchars().', 6, 'Engineering', 2, 'Internal', 'low'),
(3, '11111111-1111-4111-8111-111111111103', 'Post-Quantum Key Exchange Research Draft', 'Confidential R&D findings on lattice-based key encapsulation mechanisms.', 'report', 'CONFIDENTIAL RESEARCH DATA: Benchmark results for ML-KEM-768 vs ECDH X25519 under high-concurrency TLS 1.3 termination.', 4, 'Research', 3, 'Confidential', 'high'),
(4, '11111111-1111-4111-8111-111111111104', 'Quarterly Penetration Test & Vulnerability Matrix', 'Secret security assessment detailing remediation priorities and attack paths.', 'report', 'SECRET ASSESSMENT: Lateral movement vectors mitigated via Defense-in-Depth Layer 3 micro-segmentation and strict MAC enforcement.', 2, 'Security', 4, 'Secret', 'critical'),
(5, '11111111-1111-4111-8111-111111111105', 'Root HSM Master Key Ceremony Protocol', 'Top Secret cryptographic governance procedure restricted to CISO and Top Secret clearance.', 'config', 'TOP SECRET PROTOCOL: Quorum M-of-N hardware security module initialization and split-knowledge recovery procedures.', 1, 'Security', 5, 'Top Secret', 'critical'),
(6, '11111111-1111-4111-8111-111111111106', 'Research Lab Access Control Test Matrix', 'Confidential verification plan owned by Researcher 2 for RBAC/ABAC/DAC/MAC lab evaluation.', 'dataset', 'CONFIDENTIAL DATASET: Test vectors covering Bell-LaPadula No-Read-Up / No-Write-Down and ABAC device trust evaluation.', 5, 'Research', 3, 'Confidential', 'medium')
ON DUPLICATE KEY UPDATE `title` = VALUES(`title`), `classification_level` = VALUES(`classification_level`);

-- 9. DAC Discretionary Resource Permissions
INSERT IGNORE INTO `resource_permissions` (`resource_id`, `user_id`, `can_read`, `can_write`, `can_update`, `can_delete`, `can_download`, `can_share`, `granted_by`) VALUES
(1, 7, 1, 0, 0, 0, 0, 0, 2), -- secadmin grants read-only on Public Resource 1 to guest1
(1, 6, 1, 0, 0, 0, 1, 0, 2), -- secadmin grants read+download on Public Resource 1 to employee1
(1, 4, 1, 0, 0, 0, 1, 0, 2), -- secadmin grants read+download on Public Resource 1 to researcher1
(3, 3, 1, 0, 0, 0, 1, 0, 4), -- researcher1 grants read+download on Confidential Resource 3 to mgr_ops (clearance 3)
(3, 5, 1, 0, 1, 0, 1, 0, 4), -- researcher1 grants read+update+download on Resource 3 to researcher2
(2, 3, 1, 0, 0, 0, 1, 0, 6); -- employee1 grants read on Internal Resource 2 to mgr_ops

-- 10. ABAC & Explicit Deny Policies
INSERT INTO `access_policies` (`id`, `name`, `description`, `effect`, `priority`, `action_scope`, `require_mfa`, `is_active`, `created_by`) VALUES
(1, 'Deny Terminated Employment', 'Explicitly deny all actions if subject employment status is terminated.', 'DENY', 10, '*', 0, 1, 1),
(2, 'Deny Untrusted Device on Confidential+', 'Explicitly deny access to Confidential, Secret, or Top Secret resources from untrusted devices.', 'DENY', 20, '*', 0, 1, 1),
(3, 'Deny External Network on Secret+', 'Explicitly deny Secret and Top Secret access from external untrusted networks.', 'DENY', 30, '*', 0, 1, 1),
(4, 'Allow Research Confidential with Trusted MFA', 'Allow Research staff with Confidential+ clearance on trusted devices with MFA to access Confidential or lower resources.', 'ALLOW', 100, 'read,download,update,write,create', 1, 1, 1),
(5, 'Allow Security Department High-Assurance Access', 'Allow Security department personnel with Secret+ clearance, trusted device, and MFA.', 'ALLOW', 110, 'read,download,write,update,create,delete,share', 1, 1, 1),
(6, 'Allow Trusted MFA Confidential Read', 'Allow full-time staff with Confidential+ clearance on trusted MFA sessions to read/download Confidential resources when DAC permits.', 'ALLOW', 120, 'read,download', 1, 1, 1),
(7, 'Allow Administrative Operations with Trusted MFA', 'Allow Security department admins with Secret+ clearance, trusted device, and MFA to execute admin actions.', 'ALLOW', 90, 'user.view,user.manage,role.manage,policy.view,policy.manage,classification.manage,audit.view,alert.manage,system.settings', 1, 1, 1),
(8, 'Allow Baseline Public & Internal Access', 'Allow active staff and contractors to access Public and Internal resources on standard sessions.', 'ALLOW', 200, 'read,download,create,write,update,share', 0, 1, 1),
(9, 'Allow Directory & Lab Read Operations', 'Allow active users to view permitted directory views and run security lab tests.', 'ALLOW', 210, 'user.view,policy.view,test.run', 0, 1, 1)
ON DUPLICATE KEY UPDATE `description` = VALUES(`description`), `action_scope` = VALUES(`action_scope`), `is_active` = VALUES(`is_active`);

INSERT IGNORE INTO `policy_conditions` (`id`, `policy_id`, `category`, `attribute_name`, `operator`, `attribute_value`) VALUES
-- Policy 1: Terminated
(1, 1, 'subject', 'employment_status', 'eq', 'terminated'),
-- Policy 2: Untrusted Device on Confidential+
(2, 2, 'resource', 'classification_level', 'gte', '3'),
(3, 2, 'environment', 'device_trusted', 'eq', '0'),
-- Policy 3: External Network on Secret+
(4, 3, 'resource', 'classification_level', 'gte', '4'),
(5, 3, 'environment', 'network_type', 'eq', 'external'),
-- Policy 4: Research Confidential Trusted + MFA
(6, 4, 'subject', 'department', 'eq', 'Research'),
(7, 4, 'subject', 'clearance_level', 'gte', '3'),
(8, 4, 'resource', 'classification_level', 'lte', '3'),
(9, 4, 'environment', 'device_trusted', 'eq', '1'),
(10, 4, 'environment', 'mfa_verified', 'eq', '1'),
-- Policy 5: Security Dept High Assurance
(11, 5, 'subject', 'department', 'eq', 'Security'),
(12, 5, 'subject', 'clearance_level', 'gte', '4'),
(13, 5, 'environment', 'device_trusted', 'eq', '1'),
(14, 5, 'environment', 'mfa_verified', 'eq', '1'),
-- Policy 6: Trusted MFA Confidential Read
(15, 6, 'subject', 'employment_status', 'eq', 'full_time'),
(16, 6, 'subject', 'clearance_level', 'gte', '3'),
(17, 6, 'resource', 'classification_level', 'lte', '3'),
(18, 6, 'environment', 'device_trusted', 'eq', '1'),
(19, 6, 'environment', 'mfa_verified', 'eq', '1'),
-- Policy 7: Admin Operations with Trusted MFA
(20, 7, 'subject', 'department', 'eq', 'Security'),
(21, 7, 'subject', 'clearance_level', 'gte', '4'),
(22, 7, 'environment', 'device_trusted', 'eq', '1'),
(23, 7, 'environment', 'mfa_verified', 'eq', '1'),
-- Policy 8: Baseline Public & Internal
(24, 8, 'subject', 'employment_status', 'in', 'full_time,contractor,intern'),
(25, 8, 'resource', 'classification_level', 'lte', '2'),
-- Policy 9: Directory & Lab Testing
(26, 9, 'subject', 'employment_status', 'in', 'full_time,contractor,intern');

-- 11. System Settings
INSERT INTO `system_settings` (`setting_key`, `setting_value`, `description`) VALUES
('allow_self_registration', '0', 'Allow new users to self-register as Guest (0=Disabled, 1=Enabled)'),
('require_mfa_for_admins', '1', 'Require TOTP MFA verification for Super/Security Administrators'),
('require_mfa_for_sensitive', '1', 'Require MFA verification before accessing Confidential+ resources'),
('max_failed_attempts', '5', 'Number of failed logins before temporary account lockout'),
('lockout_seconds', '300', 'Lockout duration in seconds after exceeding failed login attempts'),
('session_idle_timeout', '1800', 'Session idle timeout in seconds')
ON DUPLICATE KEY UPDATE `description` = VALUES(`description`);
