<?php
declare(strict_types=1);

namespace SecureGate\Services;

use SecureGate\Core\AuthorizationException;
use SecureGate\Core\Database;
use SecureGate\Core\ValidationException;
use SecureGate\Core\Validator;

/**
 * Layer 4: Protected Resource Management & Mediated Delivery.
 */
class ResourceService
{
    private Database $db;
    private AuthorizationEngine $authz;
    private MacService $mac;
    private DacService $dac;
    private AuditLogger $audit;
    private string $storagePath;
    private array $secConfig;

    public function __construct(
        Database $db,
        AuthorizationEngine $authz,
        MacService $mac,
        DacService $dac,
        AuditLogger $audit,
        string $storagePath,
        array $secConfig
    ) {
        $this->db = $db;
        $this->authz = $authz;
        $this->mac = $mac;
        $this->dac = $dac;
        $this->audit = $audit;
        $this->storagePath = rtrim($storagePath, DIRECTORY_SEPARATOR);
        $this->secConfig = $secConfig;
    }

    public function listAllWithOwner(): array
    {
        return $this->db->fetchAll(
            'SELECT r.*, u.username AS owner_username, u.full_name AS owner_name
             FROM resources r
             JOIN users u ON u.id = r.owner_id
             ORDER BY r.classification_level DESC, r.created_at DESC'
        );
    }

    public function findById(int $resourceId): ?array
    {
        return $this->db->fetchOne(
            'SELECT r.*, u.username AS owner_username, u.full_name AS owner_name
             FROM resources r
             JOIN users u ON u.id = r.owner_id
             WHERE r.id = ?',
            [$resourceId]
        );
    }

    public function findByUuid(string $uuid): ?array
    {
        return $this->db->fetchOne(
            'SELECT r.*, u.username AS owner_username, u.full_name AS owner_name
             FROM resources r
             JOIN users u ON u.id = r.owner_id
             WHERE r.uuid = ?',
            [$uuid]
        );
    }

    public function createResource(int $actorUserId, array $input, ?array $uploadedFile = null): int
    {
        $title = Validator::sanitizeText((string) ($input['title'] ?? ''), 160);
        $description = Validator::sanitizeText((string) ($input['description'] ?? ''), 1000);
        $type = Validator::validateEnum((string) ($input['resource_type'] ?? 'document'), ['document', 'report', 'dataset', 'config', 'file'], 'resource type');
        $department = Validator::sanitizeText((string) ($input['department'] ?? 'General'), 60);
        $classLevel = Validator::validateIntRange($input['classification_level'] ?? 2, 1, 5, 'classification level');
        $sensitivity = Validator::validateEnum((string) ($input['sensitivity_level'] ?? 'medium'), ['low', 'medium', 'high', 'critical'], 'sensitivity level');
        $content = (string) ($input['content'] ?? '');

        if ($title === '') {
            throw new ValidationException('Resource title is required.');
        }

        // Enforce central authorization on create using simulated target attributes
        $simulatedResource = [
            'owner_id'             => $actorUserId,
            'department'           => $department,
            'classification_level' => $classLevel,
            'sensitivity_level'    => $sensitivity,
        ];
        $this->authz->authorizeOrFail($actorUserId, 'create', $simulatedResource);

        $filePath = null;
        $origName = null;
        $mimeType = null;
        $fileSize = null;

        if ($uploadedFile !== null && ($uploadedFile['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK) {
            $maxBytes = (int) ($this->secConfig['upload']['max_bytes'] ?? 5242880);
            $allowedExt = $this->secConfig['upload']['allowed_extensions'] ?? ['txt', 'md', 'pdf', 'csv', 'json'];

            $size = (int) ($uploadedFile['size'] ?? 0);
            if ($size <= 0 || $size > $maxBytes) {
                throw new ValidationException('Uploaded file exceeds maximum allowed size (5 MB).');
            }

            $origName = basename((string) $uploadedFile['name']);
            $ext = strtolower(pathinfo($origName, PATHINFO_EXTENSION));
            if (!in_array($ext, $allowedExt, true)) {
                throw new ValidationException('File type not permitted. Allowed: ' . implode(', ', $allowedExt));
            }

            if (!is_dir($this->storagePath)) {
                mkdir($this->storagePath, 0750, true);
            }

            $safeStoredName = bin2hex(random_bytes(16)) . '.' . $ext;
            $dest = $this->storagePath . DIRECTORY_SEPARATOR . $safeStoredName;
            if (!move_uploaded_file((string) $uploadedFile['tmp_name'], $dest)) {
                throw new ValidationException('Failed to store uploaded file securely.');
            }

            $finfo = new \finfo(FILEINFO_MIME_TYPE);
            $mimeType = $finfo->file($dest) ?: 'application/octet-stream';
            $filePath = $safeStoredName;
            $fileSize = $size;
        }

        $uuid = $this->generateUuidV4();
        $classLabel = $this->mac->getLabel($classLevel);

        $this->db->execute(
            'INSERT INTO resources
             (uuid, title, description, resource_type, content, file_path, original_filename, mime_type, file_size, owner_id, department, classification_level, classification_label, sensitivity_level)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $uuid,
                $title,
                $description,
                $type,
                $content,
                $filePath,
                $origName,
                $mimeType,
                $fileSize,
                $actorUserId,
                $department,
                $classLevel,
                $classLabel,
                $sensitivity,
            ]
        );

        $resourceId = $this->db->lastInsertId();
        $this->audit->log('resource_created', 'resource', 'create', 'GRANTED', $actorUserId, null, $resourceId, "Created {$classLabel} resource '{$title}'.");
        return $resourceId;
    }

    public function updateContent(int $resourceId, int $actorUserId, string $title, string $description, string $content): void
    {
        $resource = $this->findById($resourceId);
        if ($resource === null) {
            throw new ValidationException('Resource not found.');
        }

        $this->authz->authorizeOrFail($actorUserId, 'update', $resource);

        $title = Validator::sanitizeText($title, 160);
        $description = Validator::sanitizeText($description, 1000);
        if ($title === '') {
            throw new ValidationException('Title cannot be empty.');
        }

        $this->db->execute(
            'UPDATE resources SET title = ?, description = ?, content = ? WHERE id = ?',
            [$title, $description, $content, $resourceId]
        );

        $this->audit->log('resource_updated', 'resource', 'update', 'GRANTED', $actorUserId, null, $resourceId, "Updated content of resource '{$title}'.");
    }

    public function deleteResource(int $resourceId, int $actorUserId): void
    {
        $resource = $this->findById($resourceId);
        if ($resource === null) {
            throw new ValidationException('Resource not found.');
        }

        $this->authz->authorizeOrFail($actorUserId, 'delete', $resource);

        if (!empty($resource['file_path'])) {
            $full = $this->storagePath . DIRECTORY_SEPARATOR . basename((string) $resource['file_path']);
            if (is_file($full)) {
                @unlink($full);
            }
        }

        $this->db->execute('DELETE FROM resources WHERE id = ?', [$resourceId]);
        $this->audit->log('resource_deleted', 'resource', 'delete', 'GRANTED', $actorUserId, null, null, "Deleted resource '{$resource['title']}' (ID {$resourceId}).", null, 'medium');
    }

    public function getProtectedFileFullPath(array $resource): ?string
    {
        if (empty($resource['file_path'])) {
            return null;
        }
        $safeBase = basename((string) $resource['file_path']);
        $full = $this->storagePath . DIRECTORY_SEPARATOR . $safeBase;
        return is_file($full) ? $full : null;
    }

    private function generateUuidV4(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
        $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
    }
}
