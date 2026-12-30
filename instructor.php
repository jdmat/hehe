<?php
session_start();
require_once __DIR__ . '/config.php';

if (!isset($_SESSION['user_id'])) {
    header('Location: index.php');
    exit;
}

$role = strtolower(trim($_SESSION['role'] ?? ''));
if ($role !== 'instructor') {
    $routes = [
        'admin' => 'admin.php',
        'registrar' => 'registrar.php',
        'program_head' => 'program_head.php',
        'program head' => 'program_head.php',
        'professor' => 'professor.php',
        'student' => 'dashboard.php'
    ];
    header('Location: ' . ($routes[$role] ?? 'index.php'));
    exit;
}

function e($value) {
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}
function tableExists(PDO $pdo, string $table): bool {
    $stmt = $pdo->prepare('SHOW TABLES LIKE ?');
    $stmt->execute([$table]);
    return (bool)$stmt->fetchColumn();
}
function columnExists(PDO $pdo, string $table, string $column): bool {
    $stmt = $pdo->prepare("SHOW COLUMNS FROM `$table` LIKE ?");
    $stmt->execute([$column]);
    return (bool)$stmt->fetch(PDO::FETCH_ASSOC);
}
function gradePoint(float $percentage): float {
    if ($percentage >= 97) return 1.00;
    if ($percentage >= 94) return 1.25;
    if ($percentage >= 91) return 1.50;
    if ($percentage >= 88) return 1.75;
    if ($percentage >= 85) return 2.00;
    if ($percentage >= 82) return 2.25;
    if ($percentage >= 79) return 2.50;
    if ($percentage >= 76) return 2.75;
    if ($percentage >= 75) return 3.00;
    return 5.00;
}

$userId = (int)$_SESSION['user_id'];
$_SESSION['csrf_token'] = $_SESSION['csrf_token'] ?? bin2hex(random_bytes(32));
$csrfToken = $_SESSION['csrf_token'];
$profileMessage = $profileError = $gradeMessage = $gradeError = '';

// Profile information
try {
    if (!columnExists($pdo, 'users', 'profile_picture')) {
        $pdo->exec("ALTER TABLE users ADD COLUMN profile_picture VARCHAR(255) NULL DEFAULT NULL");
    }
    $profileStmt = $pdo->prepare('SELECT id, full_name, password_hash, profile_picture FROM users WHERE id = ? LIMIT 1');
    $profileStmt->execute([$userId]);
    $profileUser = $profileStmt->fetch(PDO::FETCH_ASSOC);
    if (!$profileUser) {
        session_destroy();
        header('Location: index.php');
        exit;
    }
} catch (Throwable $ex) {
    die('Unable to load instructor profile: ' . e($ex->getMessage()));
}

// Profile update
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'update_profile') {
    try {
        if (!hash_equals($_SESSION['csrf_token'] ?? '', $_POST['csrf_token'] ?? '')) {
            throw new RuntimeException('Invalid request. Please refresh the page.');
        }
        $name = trim($_POST['full_name'] ?? '');
        if ($name === '' || mb_strlen($name) < 2 || mb_strlen($name) > 100) {
            throw new RuntimeException('Full name must be 2 to 100 characters.');
        }
        $currentPassword = $_POST['current_password'] ?? '';
        $newPassword = $_POST['new_password'] ?? '';
        $confirmPassword = $_POST['confirm_password'] ?? '';
        $picture = $profileUser['profile_picture'] ?? '';
        $newUpload = false;

        if ($newPassword !== '') {
            $stored = (string)($profileUser['password_hash'] ?? '');
            if ($currentPassword === '' || !(password_verify($currentPassword, $stored) || hash_equals($stored, $currentPassword))) {
                throw new RuntimeException('Your current password is incorrect.');
            }
            if (strlen($newPassword) < 6) throw new RuntimeException('New password must be at least 6 characters.');
            if ($newPassword !== $confirmPassword) throw new RuntimeException('Password confirmation does not match.');
        } elseif ($confirmPassword !== '') {
            throw new RuntimeException('Enter a new password or leave both password fields blank.');
        }

        if (isset($_FILES['profile_picture']) && $_FILES['profile_picture']['error'] !== UPLOAD_ERR_NO_FILE) {
            $file = $_FILES['profile_picture'];
            if ($file['error'] !== UPLOAD_ERR_OK) throw new RuntimeException('Picture upload failed.');
            if ($file['size'] > 5 * 1024 * 1024) throw new RuntimeException('Picture must not exceed 5 MB.');
            $mime = (new finfo(FILEINFO_MIME_TYPE))->file($file['tmp_name']);
            $types = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/webp' => 'webp', 'image/gif' => 'gif'];
            if (!isset($types[$mime]) || getimagesize($file['tmp_name']) === false) {
                throw new RuntimeException('Only JPG, PNG, WEBP, and GIF images are allowed.');
            }
            $dir = __DIR__ . '/uploads/profile';
            if (!is_dir($dir) && !mkdir($dir, 0755, true)) throw new RuntimeException('Cannot create profile upload folder.');
            $filename = 'instructor_' . $userId . '_' . bin2hex(random_bytes(8)) . '.' . $types[$mime];
            if (!move_uploaded_file($file['tmp_name'], $dir . '/' . $filename)) throw new RuntimeException('Cannot save profile picture.');
            $picture = 'uploads/profile/' . $filename;
            $newUpload = true;
        }

        if ($newPassword !== '') {
            $up = $pdo->prepare('UPDATE users SET full_name = ?, profile_picture = ?, password_hash = ? WHERE id = ?');
            $up->execute([$name, $picture, password_hash($newPassword, PASSWORD_DEFAULT), $userId]);
        } else {
            $up = $pdo->prepare('UPDATE users SET full_name = ?, profile_picture = ? WHERE id = ?');
            $up->execute([$name, $picture, $userId]);
        }
        $old = $profileUser['profile_picture'] ?? '';
        if ($newUpload && $old && strpos($old, 'uploads/profile/') === 0 && is_file(__DIR__ . '/' . $old)) @unlink(__DIR__ . '/' . $old);
        $_SESSION['full_name'] = $name;
        $profileMessage = 'Profile updated successfully.';
        $profileStmt->execute([$userId]);
        $profileUser = $profileStmt->fetch(PDO::FETCH_ASSOC);
    } catch (Throwable $ex) {
        $profileError = $ex->getMessage();
    }
}

$displayName = $profileUser['full_name'] ?: ($_SESSION['full_name'] ?? 'Instructor');
$picture = $profileUser['profile_picture'] ?? '';
$pictureUrl = ($picture && is_file(__DIR__ . '/' . $picture)) ? $picture : '';

// Detect which assignment structure is installed.
$assignmentMode = '';
$assignedSubjects = [];
$students = [];
try {
    if (false && tableExists($pdo, 'section_subjects') && tableExists($pdo, 'section_students') && tableExists($pdo, 'sections')) { // Disabled: Program Head assignments are saved in instructor_section_subjects.
        $assignmentMode = 'section_tables';

        // Section label column differs between database versions.
        $sectionColumn = null;
        foreach (['section_name', 'name', 'section', 'section_code', 'code'] as $candidate) {
            if (columnExists($pdo, 'sections', $candidate)) {
                $sectionColumn = $candidate;
                break;
            }
        }
        if ($sectionColumn === null) {
            throw new RuntimeException("The sections table needs a section label column (for example name, section, or section_code).");
        }
        $sectionLabel = "sec.`" . $sectionColumn . "`";

        $q = $pdo->prepare("SELECT DISTINCT s.id, s.code, s.title, s.units, s.year_level, s.semester,
                sec.id AS section_id, {$sectionLabel} AS section_name
            FROM section_subjects ss
            INNER JOIN sections sec ON sec.id = ss.section_id
            INNER JOIN subjects s ON s.id = ss.subject_id
            WHERE ss.instructor_id = ?
            ORDER BY section_name, s.year_level, s.semester, s.code");
        $q->execute([$userId]);
        $assignedSubjects = $q->fetchAll(PDO::FETCH_ASSOC);

        $q = $pdo->prepare("SELECT DISTINCT u.id, u.student_no, u.full_name,
                {$sectionLabel} AS section_name
            FROM section_students sx
            INNER JOIN sections sec ON sec.id = sx.section_id
            INNER JOIN users u ON u.id = sx.student_id
            INNER JOIN section_subjects ss ON ss.section_id = sx.section_id
            WHERE ss.instructor_id = ? AND u.role = 'student'
            ORDER BY section_name, u.full_name");
        $q->execute([$userId]);
        $students = $q->fetchAll(PDO::FETCH_ASSOC);
    } elseif (tableExists($pdo, 'instructor_section_subjects')) {
        $assignmentMode = 'legacy_table';
        $q = $pdo->prepare("SELECT DISTINCT s.id, s.code, s.title, s.units, s.year_level, s.semester, iss.section AS section_name
            FROM instructor_section_subjects iss
            INNER JOIN subjects s ON s.id = iss.subject_id
            WHERE iss.instructor_id = ? ORDER BY iss.section, s.year_level, s.semester, s.code");
        $q->execute([$userId]);
        $assignedSubjects = $q->fetchAll(PDO::FETCH_ASSOC);

        // Program Head stores the student's section directly in users.section.
        // Use that field first so the assigned section appears even when the
        // separate students table is not linked with users.user_id.
        if (columnExists($pdo, 'users', 'section')) {
            $studentNoSelect = columnExists($pdo, 'users', 'student_no') ? 'u.student_no' : "'' AS student_no";
            $q = $pdo->prepare("SELECT DISTINCT u.id, {$studentNoSelect}, u.full_name,
                    u.section AS section_name
                FROM users u
                INNER JOIN instructor_section_subjects iss
                    ON TRIM(iss.section) = TRIM(u.section)
                WHERE iss.instructor_id = ? AND LOWER(u.role) = 'student'
                ORDER BY u.section, u.full_name");
            $q->execute([$userId]);
            $students = $q->fetchAll(PDO::FETCH_ASSOC);
        } elseif (tableExists($pdo, 'students') && columnExists($pdo, 'students', 'section') && columnExists($pdo, 'students', 'user_id')) {
            $studentNoSelect = columnExists($pdo, 'users', 'student_no') ? 'u.student_no' : "'' AS student_no";
            $q = $pdo->prepare("SELECT DISTINCT u.id, {$studentNoSelect}, u.full_name,
                    st.section AS section_name
                FROM users u INNER JOIN students st ON st.user_id = u.id
                INNER JOIN instructor_section_subjects iss ON TRIM(iss.section) = TRIM(st.section)
                WHERE iss.instructor_id = ? AND LOWER(u.role) = 'student'
                ORDER BY st.section, u.full_name");
            $q->execute([$userId]);
            $students = $q->fetchAll(PDO::FETCH_ASSOC);
        }
    }
} catch (Throwable $ex) {
    die('Unable to load instructor assignments. Check your Program Head assignment tables. Database error: ' . e($ex->getMessage()));
}

// Build assigned subject IDs and student IDs for strict authorization.
$assignedSubjectIds = array_values(array_unique(array_map('intval', array_column($assignedSubjects, 'id'))));
$studentIds = array_values(array_unique(array_map('intval', array_column($students, 'id'))));
$sid = (int)($_GET['student_id'] ?? $_POST['student_id'] ?? 0);
if (!in_array($sid, $studentIds, true)) $sid = 0;

// Save a semester's component scores. Only assigned subjects and assigned-section students are accepted.
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'save_grades') {
    try {
        if (!hash_equals($_SESSION['csrf_token'] ?? '', $_POST['csrf_token'] ?? '')) throw new RuntimeException('Invalid request. Refresh the page.');
        if (!$sid || !in_array($sid, $studentIds, true)) throw new RuntimeException('This student is not in your assigned section.');
        if (!tableExists($pdo, 'instructor_grade_components')) throw new RuntimeException('Missing instructor_grade_components table. Run the SQL setup first.');
        $submitted = array_values(array_unique(array_map('intval', $_POST['subject_ids'] ?? [])));
        if (!$submitted) throw new RuntimeException('No assigned subjects were submitted.');
        foreach ($submitted as $subjectId) {
            if (!in_array($subjectId, $assignedSubjectIds, true)) throw new RuntimeException('You are not assigned to one or more submitted subjects.');
        }
        $pdo->beginTransaction();
        $componentSave = $pdo->prepare("INSERT INTO instructor_grade_components
            (student_id, subject_id, performance_task, attendance, quizzes_exams, activities, weighted_total)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE performance_task = VALUES(performance_task), attendance = VALUES(attendance),
            quizzes_exams = VALUES(quizzes_exams), activities = VALUES(activities), weighted_total = VALUES(weighted_total)");
        $gradeSave = $pdo->prepare("INSERT INTO grades (user_id, subject_id, grade, is_ongoing, remark)
            VALUES (?, ?, ?, 0, NULL)
            ON DUPLICATE KEY UPDATE grade = VALUES(grade), is_ongoing = 0, remark = NULL");
        foreach ($submitted as $subjectId) {
            $components = [];
            foreach (['performance_task', 'attendance', 'quizzes_exams', 'activities'] as $field) {
                $raw = trim($_POST[$field][$subjectId] ?? '');
                if ($raw === '' || !is_numeric($raw)) throw new RuntimeException('Please enter all component scores from 0 to 100.');
                $number = (float)$raw;
                if ($number < 0 || $number > 100) throw new RuntimeException('Component scores must be between 0 and 100.');
                $components[$field] = $number;
            }
            $total = ($components['performance_task'] * 0.40) + ($components['attendance'] * 0.10) + ($components['quizzes_exams'] * 0.30) + ($components['activities'] * 0.20);
            $point = gradePoint($total);
            $componentSave->execute([$sid, $subjectId, $components['performance_task'], $components['attendance'], $components['quizzes_exams'], $components['activities'], round($total, 2)]);
            $gradeSave->execute([$sid, $subjectId, $point]);
        }
        $pdo->commit();
        $gradeMessage = 'Grades and weighted totals saved successfully.';
    } catch (Throwable $ex) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        $gradeError = $ex->getMessage();
    }
}

// Load grades only for the selected student and subjects assigned to this instructor.
$bySemester = [];
if ($sid && $assignedSubjectIds) {
    $marks = implode(',', array_fill(0, count($assignedSubjectIds), '?'));
    $sql = "SELECT s.id, s.code, s.title, s.units, s.year_level, s.semester,
                   g.grade, g.is_ongoing, g.remark,
                   c.performance_task, c.attendance, c.quizzes_exams, c.activities, c.weighted_total
            FROM subjects s
            LEFT JOIN grades g ON g.subject_id = s.id AND g.user_id = ?
            LEFT JOIN instructor_grade_components c ON c.subject_id = s.id AND c.student_id = ?
            WHERE s.id IN ($marks)
            ORDER BY s.year_level, s.semester, s.id";
    $stmt = $pdo->prepare($sql);
    $stmt->execute(array_merge([$sid, $sid], $assignedSubjectIds));
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $key = (string)($row['year_level'] ?? '0') . '-' . (string)($row['semester'] ?? '0');
        $bySemester[$key][] = $row;
    }
}
$selectedStudentName = '';
foreach ($students as $st) if ((int)$st['id'] === $sid) { $selectedStudentName = $st['full_name']; break; }
$ord = [1 => '1st', 2 => '2nd', 3 => '3rd', 4 => '4th'];
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Instructor Dashboard | BCC</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}body{font-family:Arial,Helvetica,sans-serif;background:#4C0808;color:#282828;min-height:100vh}.wrap{max-width:1200px;margin:auto;padding:25px 20px 50px}.header{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:15px;margin-bottom:25px}.brand{display:flex;align-items:center;gap:13px}.logo{width:52px;height:52px;border-radius:50%;background:#fff;color:#4C0808;border:3px solid #E8D5A5;display:flex;justify-content:center;align-items:center;font-size:17px;font-weight:bold}.brand h1{color:#fff;font-size:20px}.brand p{color:#E8D5A5;font-size:12px;margin-top:4px}.user-info{display:flex;align-items:center;gap:15px;flex-wrap:wrap}.profile-trigger{display:flex;align-items:center;gap:10px;border:0;background:transparent;color:#fff;cursor:pointer;text-align:left;padding:5px;border-radius:9px}.profile-trigger:hover{background:rgba(255,255,255,.1)}.profile-avatar{width:45px;height:45px;border-radius:50%;object-fit:cover;border:2px solid #E8D5A5;background:#fff}.profile-initial{display:flex;align-items:center;justify-content:center;color:#4C0808;font-weight:bold}.user-name{display:block;color:#fff;font-size:14px;font-weight:bold;max-width:190px;overflow-wrap:anywhere}.role-label{display:block;color:#E8D5A5;font-size:11px;text-transform:uppercase;margin-top:4px}.logout{text-decoration:none;background:#fff;color:#4C0808;padding:10px 17px;border-radius:7px;font-size:13px;font-weight:bold}.logout:hover{background:#E8D5A5}.welcome{color:#fff;margin-bottom:20px}.welcome h2{font-size:24px;margin-bottom:7px}.welcome p{font-size:13px;color:#E8D5A5}.card{background:#fff;border-radius:12px;padding:22px;margin-bottom:18px;box-shadow:0 5px 18px rgba(0,0,0,.12)}.card-title{color:#4C0808;font-size:17px;font-weight:bold;margin-bottom:18px}.semester-title{color:#4C0808;font-size:18px;margin-bottom:17px;border-left:4px solid #D4AF37;padding-left:12px}select,input[type=number],input[type=text],input[type=password],input[type=file]{font:inherit;border:1px solid #ddd;border-radius:7px;padding:10px;background:#fff}.student-select{display:block;width:100%;max-width:450px;margin-top:9px}input[type=number]{width:90px;padding:8px}select:focus,input:focus{outline:2px solid #4C0808;outline-offset:2px}.table-scroll{width:100%;overflow-x:auto}table{width:100%;border-collapse:collapse;min-width:950px}th{background:#4C0808;color:#fff;padding:13px 10px;text-align:left;font-size:12px;font-weight:600}td{padding:12px 10px;border-bottom:1px solid #eee;font-size:13px;vertical-align:middle}tbody tr:hover{background:#FAF7F3}.primary-button,.secondary-button{border:0;border-radius:7px;padding:11px 16px;font-weight:bold;cursor:pointer;font-size:13px}.primary-button{background:#4C0808;color:#fff}.primary-button:hover{background:#6b1111}.secondary-button{background:#eee;color:#333}.save-area{display:flex;justify-content:flex-end;margin-top:18px}.form-message{padding:11px 13px;border-radius:7px;margin:15px 0;font-size:13px}.form-success{background:#E3F3EA;color:#1F7A4D}.form-error{background:#FDE8E6;color:#B42318}.empty{text-align:center;padding:30px;color:#777}.weight-note{background:#faf7f3;border:1px solid #eadfc9;border-radius:8px;padding:13px;margin:12px 0 18px;font-size:12px;color:#4C0808;line-height:1.8}.weight-note strong{margin-right:10px}.subject-section{font-size:12px;color:#777;margin-top:4px}.computed{font-weight:bold;color:#4C0808;white-space:nowrap}.profile-modal{display:none;position:fixed;inset:0;z-index:999;background:rgba(0,0,0,.65);align-items:center;justify-content:center;padding:18px}.profile-modal.show{display:flex}.profile-dialog{width:100%;max-width:480px;max-height:92vh;overflow-y:auto;background:#fff;border-radius:14px;padding:25px;box-shadow:0 15px 45px rgba(0,0,0,.25)}.profile-dialog h2{color:#4C0808;margin-bottom:6px;font-size:21px}.subtext{color:#777;font-size:12px;margin-bottom:20px}.profile-form label{display:block;color:#444;font-weight:bold;font-size:12px;margin:13px 0 6px}.profile-form input[type=text],.profile-form input[type=password],.profile-form input[type=file]{width:100%;font-size:13px}.profile-preview{width:90px;height:90px;object-fit:cover;border-radius:50%;border:3px solid #E8D5A5;display:block;margin:0 auto 12px;background:#f5f5f5}.profile-actions{display:flex;justify-content:flex-end;gap:9px;margin-top:20px}.footer{text-align:center;color:#E8D5A5;font-size:11px;margin-top:25px;line-height:1.7}@media(max-width:700px){.wrap{padding:18px 12px 35px}.header{align-items:flex-start}.brand h1{font-size:16px}.welcome h2{font-size:20px}.user-info{width:100%;justify-content:space-between}.profile-trigger .user-name{max-width:150px}.card{padding:16px}.profile-dialog{padding:20px}}
</style>
</head>
<body>
<div class="wrap">
<header class="header">
    <div class="brand"><div class="logo">BCC</div><div><h1>Subject Checklist</h1><p>Binangonan Catholic College</p></div></div>
    <div class="user-info">
        <button type="button" class="profile-trigger" id="openProfile" title="Edit your profile">
            <?php if ($pictureUrl): ?><img src="<?= e($pictureUrl) ?>" class="profile-avatar" alt="Profile picture"><?php else: ?><span class="profile-avatar profile-initial"><?= e(strtoupper(substr($displayName,0,1))) ?></span><?php endif; ?>
            <span><span class="user-name"><?= e($displayName) ?></span><span class="role-label">Instructor Account</span></span>
        </button>
        <a href="logout.php" class="logout">Log Out</a>
    </div>
</header>
<div class="welcome"><h2>Welcome, <?= e($displayName) ?>!</h2><p>Manage grades only for the subjects and sections assigned to you.</p></div>
<div class="card">
    <div class="card-title">Your Assigned Subjects</div>
    <?php if (!$assignmentMode): ?><div class="form-message form-error">No supported instructor assignment table was found. Your Program Head assignment table must be <strong>section_subjects</strong> with <strong>section_students</strong>, or <strong>instructor_section_subjects</strong>.</div><?php elseif (!$assignedSubjects): ?><div class="empty">You do not have any assigned subjects yet.</div><?php else: ?>
        <div class="table-scroll"><table style="min-width:650px"><thead><tr><th>Section</th><th>Subject Code</th><th>Subject</th><th>Year</th><th>Semester</th></tr></thead><tbody>
        <?php foreach ($assignedSubjects as $a): ?><tr><td><?= e($a['section_name'] ?? 'Assigned section') ?></td><td><strong><?= e($a['code']) ?></strong></td><td><?= e($a['title']) ?></td><td><?= e($a['year_level']) ?></td><td><?= e($a['semester']) ?></td></tr><?php endforeach; ?>
        </tbody></table></div>
    <?php endif; ?>
</div>
<div class="card">
    <div class="card-title">Student Grade Management</div>
    <form method="get"><label for="student_id"><strong>Select Student:</strong></label>
        <select name="student_id" id="student_id" class="student-select" onchange="this.form.submit()"><option value="">-- Choose Student --</option>
        <?php foreach ($students as $st): ?><option value="<?= (int)$st['id'] ?>" <?= (int)$st['id']===$sid?'selected':'' ?>><?= e($st['full_name']) ?> (<?= e($st['student_no'] ?? '') ?>) — <?= e($st['section_name'] ?? '') ?></option><?php endforeach; ?>
        </select>
    </form>
    <?php if ($gradeMessage): ?><div class="form-message form-success"><?= e($gradeMessage) ?></div><?php endif; ?>
    <?php if ($gradeError): ?><div class="form-message form-error"><?= e($gradeError) ?></div><?php endif; ?>
    <?php if (!$students): ?><div class="empty">No students were found in your assigned sections. Check that students are linked to sections.</div><?php endif; ?>
</div>
<?php if ($sid): ?>
<div class="card"><div class="card-title">Selected Student</div><p><strong>Full Name:</strong> <?= e($selectedStudentName) ?></p></div>
<?php if (!$bySemester): ?><div class="card empty">No assigned subjects are available for this student.</div><?php else: ?>
<?php foreach ($bySemester as $semesterKey => $subjectRows): [$year,$sem] = explode('-', $semesterKey, 2); $yearLabel=$ord[(int)$year]??$year; $semLabel=$ord[(int)$sem]??$sem; ?>
<div class="card">
    <h2 class="semester-title"><?= e($yearLabel) ?> Year - <?= e($semLabel) ?> Semester</h2>
    <div class="weight-note"><strong>Grading Breakdown:</strong> Performance Task 40% · Attendance 10% · Quizzes / Exams 30% · Activities 20%<br>Enter each component as a score from 0 to 100. The weighted total and equivalent grade are computed automatically.</div>
    <form method="post">
        <input type="hidden" name="action" value="save_grades"><input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>"><input type="hidden" name="student_id" value="<?= $sid ?>">
        <?php foreach ($subjectRows as $r): ?><input type="hidden" name="subject_ids[]" value="<?= (int)$r['id'] ?>"><?php endforeach; ?>
        <div class="table-scroll"><table><thead><tr><th>Subject</th><th>Units</th><th>Performance Task (40%)</th><th>Attendance (10%)</th><th>Quizzes / Exams (30%)</th><th>Activities (20%)</th><th>Weighted Total</th><th>Grade (1–5)</th></tr></thead><tbody>
        <?php foreach ($subjectRows as $r): $id=(int)$r['id']; $pt=$r['performance_task']===null?'':(float)$r['performance_task']; $att=$r['attendance']===null?'':(float)$r['attendance']; $qe=$r['quizzes_exams']===null?'':(float)$r['quizzes_exams']; $act=$r['activities']===null?'':(float)$r['activities']; $total=$r['weighted_total']; ?>
        <tr>
            <td><strong><?= e($r['code']) ?></strong><div class="subject-section"><?= e($r['title']) ?></div></td><td><?= e($r['units']) ?></td>
            <td><input class="component" type="number" min="0" max="100" step="0.01" name="performance_task[<?= $id ?>]" value="<?= e($pt) ?>" data-weight="0.4" required></td>
            <td><input class="component" type="number" min="0" max="100" step="0.01" name="attendance[<?= $id ?>]" value="<?= e($att) ?>" data-weight="0.1" required></td>
            <td><input class="component" type="number" min="0" max="100" step="0.01" name="quizzes_exams[<?= $id ?>]" value="<?= e($qe) ?>" data-weight="0.3" required></td>
            <td><input class="component" type="number" min="0" max="100" step="0.01" name="activities[<?= $id ?>]" value="<?= e($act) ?>" data-weight="0.2" required></td>
            <td class="computed"><span class="total-display"><?= $total===null?'—':e(number_format((float)$total,2)).'%' ?></span></td>
            <td class="computed"><span class="grade-display"><?= $r['grade']===null?'—':e(number_format((float)$r['grade'],2)) ?></span></td>
        </tr>
        <?php endforeach; ?></tbody></table></div>
        <div class="save-area"><button type="submit" class="primary-button">Save Grades for This Semester</button></div>
    </form>
</div>
<?php endforeach; endif; ?>
<?php else: ?><div class="card empty">Please select a student from one of your assigned sections.</div><?php endif; ?>

<div class="profile-modal" id="profileModal" aria-hidden="true"><div class="profile-dialog" role="dialog" aria-modal="true" aria-labelledby="profileTitle">
    <h2 id="profileTitle">Profile Settings</h2><p class="subtext">Update your profile picture, full name, or password.</p>
    <?php if ($profileMessage): ?><div class="form-message form-success"><?= e($profileMessage) ?></div><?php endif; ?><?php if ($profileError): ?><div class="form-message form-error"><?= e($profileError) ?></div><?php endif; ?>
    <form class="profile-form" method="post" enctype="multipart/form-data"><input type="hidden" name="action" value="update_profile"><input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
        <?php if ($pictureUrl): ?><img src="<?= e($pictureUrl) ?>" class="profile-preview" id="profilePreview" alt="Profile preview"><?php else: ?><div class="profile-preview profile-initial" id="profilePreview" style="font-size:30px"><?= e(strtoupper(substr($displayName,0,1))) ?></div><?php endif; ?>
        <label for="profile_picture">Profile Picture (JPG, PNG, WEBP, GIF; max 5 MB)</label><input type="file" name="profile_picture" id="profile_picture" accept="image/jpeg,image/png,image/webp,image/gif">
        <label for="full_name">Full Name</label><input type="text" name="full_name" id="full_name" value="<?= e($displayName) ?>" maxlength="100" required>
        <hr style="border:0;border-top:1px solid #eee;margin:20px 0"><p style="font-size:13px;color:#4C0808;font-weight:bold">Change Password (optional)</p>
        <label for="current_password">Current Password</label><input type="password" name="current_password" id="current_password" autocomplete="current-password">
        <label for="new_password">New Password</label><input type="password" name="new_password" id="new_password" minlength="6" autocomplete="new-password" placeholder="At least 6 characters">
        <label for="confirm_password">Confirm New Password</label><input type="password" name="confirm_password" id="confirm_password" minlength="6" autocomplete="new-password">
        <div class="profile-actions"><button type="button" class="secondary-button" id="closeProfile">Cancel</button><button type="submit" class="primary-button">Save Changes</button></div>
    </form>
</div></div>
<div class="footer">© <?= date('Y') ?> Binangonan Catholic College<br>Subject Checklist and Grade Monitor</div>
</div>
<script>
document.addEventListener('DOMContentLoaded',function(){
 const modal=document.getElementById('profileModal'),open=document.getElementById('openProfile'),close=document.getElementById('closeProfile'),file=document.getElementById('profile_picture');
 function show(){modal.classList.add('show');modal.setAttribute('aria-hidden','false');document.body.style.overflow='hidden';document.getElementById('full_name')?.focus();}
 function hide(){modal.classList.remove('show');modal.setAttribute('aria-hidden','true');document.body.style.overflow='';}
 open?.addEventListener('click',show);close?.addEventListener('click',hide);modal?.addEventListener('click',e=>{if(e.target===modal)hide();});document.addEventListener('keydown',e=>{if(e.key==='Escape'&&modal.classList.contains('show'))hide();});
 file?.addEventListener('change',function(){const f=this.files?.[0];if(!f)return;if(!f.type.startsWith('image/')){alert('Please select an image file.');this.value='';return;}const reader=new FileReader();reader.onload=e=>{let preview=document.getElementById('profilePreview');if(preview.tagName.toLowerCase()!=='img'){const img=document.createElement('img');img.id='profilePreview';img.className='profile-preview';img.alt='Profile preview';preview.replaceWith(img);preview=img;}preview.src=e.target.result;};reader.readAsDataURL(f);});
 document.querySelectorAll('form').forEach(form=>{if(!form.querySelector('.component'))return;const inputs=[...form.querySelectorAll('.component')];const rows=[...new Set(inputs.map(x=>x.name.match(/\[(\d+)\]/)?.[1]).filter(Boolean))];function update(){rows.forEach(id=>{let sum=0,valid=true;inputs.filter(x=>x.name.endsWith('['+id+']')).forEach(x=>{if(x.value===''){valid=false;return;}sum+=Number(x.value)*Number(x.dataset.weight);});const row=inputs.find(x=>x.name.endsWith('['+id+']'))?.closest('tr');if(!row)return;row.querySelector('.total-display').textContent=valid?sum.toFixed(2)+'%':'—';let gp='—';if(valid){gp=sum>=97?'1.00':sum>=94?'1.25':sum>=91?'1.50':sum>=88?'1.75':sum>=85?'2.00':sum>=82?'2.25':sum>=79?'2.50':sum>=76?'2.75':sum>=75?'3.00':'5.00';}row.querySelector('.grade-display').textContent=gp;});}inputs.forEach(x=>x.addEventListener('input',update));update();});
 if(modal?.querySelector('.form-message'))show();
});
</script>
</body>
</html>

