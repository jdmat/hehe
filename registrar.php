
<?php
session_start();
require_once __DIR__ . '/config.php';

/* =========================================================
   AUTHENTICATION
========================================================= */

if (!isset($_SESSION['user_id'])) {
    header('Location: index.php');
    exit;
}

$role = strtolower(trim($_SESSION['role'] ?? ''));

if ($role !== 'registrar') {
    header('Location: index.php');
    exit;
}

$registrarId = (int) $_SESSION['user_id'];

function e($value) {
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

function flashMessage($type, $message) {
    $_SESSION['registrar_message'] = [
        'type' => $type,
        'message' => $message
    ];
}

function goToPage($page = 'overview') {
    header('Location: registrar.php?page=' . urlencode($page));
    exit;
}

/* =========================================================
   CSRF TOKEN
========================================================= */

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$csrfToken = $_SESSION['csrf_token'];

/* =========================================================
   DATABASE SETUP
========================================================= */

try {
    /*
       The uploaded SQL structure contains the users table.
       Subjects are created only if the table does not exist.
    */

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS subjects (
            id INT AUTO_INCREMENT PRIMARY KEY,
            code VARCHAR(50) NOT NULL,
            title VARCHAR(200) NOT NULL,
            units INT NOT NULL DEFAULT 3,
            prerequisite VARCHAR(200) DEFAULT NULL,
            year_level VARCHAR(50) DEFAULT NULL,
            semester VARCHAR(50) DEFAULT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    ");

    $userColumns = $pdo->query("SHOW COLUMNS FROM users")
        ->fetchAll(PDO::FETCH_COLUMN);

    $requiredUserColumns = [
        'id',
        'student_no',
        'username',
        'password_hash',
        'role',
        'full_name',
        'email',
        'status',
        'profile_picture',
        'program',
        'section'
    ];

    foreach ($requiredUserColumns as $column) {
        if (!in_array($column, $userColumns, true)) {
            throw new RuntimeException(
                "Missing users table column: " . $column
            );
        }
    }

} catch (Throwable $ex) {
    die('Database setup error: ' . e($ex->getMessage()));
}

/* =========================================================
   GET REGISTRAR PROFILE
========================================================= */

$stmt = $pdo->prepare("
    SELECT id, full_name, username, password_hash, profile_picture
    FROM users
    WHERE id = ?
      AND LOWER(role) = 'registrar'
    LIMIT 1
");

$stmt->execute([$registrarId]);
$profileUser = $stmt->fetch(PDO::FETCH_ASSOC);

if (!$profileUser) {
    session_destroy();
    header('Location: index.php');
    exit;
}

/* =========================================================
   PROFILE UPDATE
========================================================= */

$profileMessage = '';
$profileError = '';

if (
    $_SERVER['REQUEST_METHOD'] === 'POST' &&
    ($_POST['action'] ?? '') === 'update_profile'
) {
    try {
        if (!hash_equals(
            $_SESSION['csrf_token'] ?? '',
            $_POST['csrf_token'] ?? ''
        )) {
            throw new RuntimeException('Invalid request. Please refresh the page.');
        }

        $newName = trim($_POST['full_name'] ?? '');
        $newUsername = trim($_POST['username'] ?? '');

        if ($newName === '' || mb_strlen($newName) < 2 || mb_strlen($newName) > 150) {
            throw new RuntimeException('Please enter a valid full name.');
        }

        if (
            $newUsername === '' ||
            !preg_match('/^[a-zA-Z0-9_.-]{3,50}$/', $newUsername)
        ) {
            throw new RuntimeException(
                'Username must be 3 to 50 characters and may contain letters, numbers, dots, dashes, and underscores.'
            );
        }

        $checkUsername = $pdo->prepare("
            SELECT id
            FROM users
            WHERE username = ?
              AND id <> ?
            LIMIT 1
        ");

        $checkUsername->execute([$newUsername, $registrarId]);

        if ($checkUsername->fetch()) {
            throw new RuntimeException('Username is already being used.');
        }

        $currentPassword = $_POST['current_password'] ?? '';
        $newPassword = $_POST['new_password'] ?? '';
        $confirmPassword = $_POST['confirm_password'] ?? '';

        $newPicturePath = $profileUser['profile_picture'] ?? '';
        $uploadedNewPicture = false;

        if ($newPassword !== '') {
            if ($currentPassword === '') {
                throw new RuntimeException('Enter your current password.');
            }

            $storedPassword = (string)$profileUser['password_hash'];

            $passwordIsValid =
                password_verify($currentPassword, $storedPassword) ||
                hash_equals($storedPassword, $currentPassword);

            if (!$passwordIsValid) {
                throw new RuntimeException('Your current password is incorrect.');
            }

            if (strlen($newPassword) < 6) {
                throw new RuntimeException('New password must be at least 6 characters.');
            }

            if ($newPassword !== $confirmPassword) {
                throw new RuntimeException('New passwords do not match.');
            }
        } elseif ($currentPassword !== '' || $confirmPassword !== '') {
            throw new RuntimeException(
                'Complete all password fields or leave them blank.'
            );
        }

        /* PROFILE PICTURE */

        if (
            isset($_FILES['profile_picture']) &&
            $_FILES['profile_picture']['error'] !== UPLOAD_ERR_NO_FILE
        ) {
            if ($_FILES['profile_picture']['error'] !== UPLOAD_ERR_OK) {
                throw new RuntimeException('There was a problem uploading your picture.');
            }

            if ($_FILES['profile_picture']['size'] > 5 * 1024 * 1024) {
                throw new RuntimeException('Profile picture must not exceed 5 MB.');
            }

            $tmpFile = $_FILES['profile_picture']['tmp_name'];
            $mime = (new finfo(FILEINFO_MIME_TYPE))->file($tmpFile);

            $allowedTypes = [
                'image/jpeg' => 'jpg',
                'image/png'  => 'png',
                'image/webp' => 'webp',
                'image/gif'  => 'gif'
            ];

            if (
                !isset($allowedTypes[$mime]) ||
                getimagesize($tmpFile) === false
            ) {
                throw new RuntimeException(
                    'Only JPG, PNG, WEBP, and GIF images are allowed.'
                );
            }

            $uploadDirectory = __DIR__ . '/uploads/profile';

            if (!is_dir($uploadDirectory) &&
                !mkdir($uploadDirectory, 0755, true)) {
                throw new RuntimeException('Unable to create profile upload folder.');
            }

            $fileName = 'registrar_' . $registrarId . '_' .
                bin2hex(random_bytes(8)) . '.' . $allowedTypes[$mime];

            if (!move_uploaded_file(
                $tmpFile,
                $uploadDirectory . '/' . $fileName
            )) {
                throw new RuntimeException('Unable to save uploaded picture.');
            }

            $newPicturePath = 'uploads/profile/' . $fileName;
            $uploadedNewPicture = true;
        }

        if ($newPassword !== '') {
            $update = $pdo->prepare("
                UPDATE users
                SET full_name = ?,
                    username = ?,
                    profile_picture = ?,
                    password_hash = ?
                WHERE id = ?
                  AND LOWER(role) = 'registrar'
            ");

            $update->execute([
                $newName,
                $newUsername,
                $newPicturePath,
                password_hash($newPassword, PASSWORD_DEFAULT),
                $registrarId
            ]);
        } else {
            $update = $pdo->prepare("
                UPDATE users
                SET full_name = ?,
                    username = ?,
                    profile_picture = ?
                WHERE id = ?
                  AND LOWER(role) = 'registrar'
            ");

            $update->execute([
                $newName,
                $newUsername,
                $newPicturePath,
                $registrarId
            ]);
        }

        $oldPicture = $profileUser['profile_picture'] ?? '';

        if (
            $uploadedNewPicture &&
            $oldPicture !== '' &&
            strpos($oldPicture, 'uploads/profile/') === 0
        ) {
            $oldPath = __DIR__ . '/' . $oldPicture;

            if (is_file($oldPath)) {
                @unlink($oldPath);
            }
        }

        $_SESSION['full_name'] = $newName;

        $profileMessage = 'Your profile has been updated successfully.';

        $stmt = $pdo->prepare("
            SELECT id, full_name, username, password_hash, profile_picture
            FROM users
            WHERE id = ?
            LIMIT 1
        ");

        $stmt->execute([$registrarId]);
        $profileUser = $stmt->fetch(PDO::FETCH_ASSOC);

    } catch (Throwable $ex) {
        $profileError = $ex->getMessage();
    }
}

/* =========================================================
   OTHER POST ACTIONS
========================================================= */

if (
    $_SERVER['REQUEST_METHOD'] === 'POST' &&
    ($_POST['action'] ?? '') !== 'update_profile'
) {
    $action = $_POST['action'] ?? '';

    if (!hash_equals(
        $_SESSION['csrf_token'] ?? '',
        $_POST['csrf_token'] ?? ''
    )) {
        flashMessage('error', 'Invalid request. Please refresh the page.');
        goToPage();
    }

    /* ADD STUDENT OR INSTRUCTOR */

    if ($action === 'add_user') {
        $userRole = strtolower(trim($_POST['role'] ?? ''));
        $studentNo = trim($_POST['student_no'] ?? '');
        $fullName = trim($_POST['full_name'] ?? '');
        $username = trim($_POST['username'] ?? '');
        $email = trim($_POST['email'] ?? '');
        $password = $_POST['password'] ?? '';
        $program = trim($_POST['program'] ?? '');
        $section = trim($_POST['section'] ?? '');

        $returnPage = $userRole === 'instructor'
            ? 'instructors'
            : 'students';

        try {
            if (!in_array($userRole, ['student', 'instructor'], true)) {
                throw new RuntimeException('Invalid account type.');
            }

            if ($fullName === '' || mb_strlen($fullName) < 2) {
                throw new RuntimeException('Please enter the full name.');
            }

            if (
                $username === '' ||
                !preg_match('/^[a-zA-Z0-9_.-]{3,50}$/', $username)
            ) {
                throw new RuntimeException('Enter a valid username (3 to 50 characters).');
            }

            if (strlen($password) < 6) {
                throw new RuntimeException('Password must be at least 6 characters.');
            }

            if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
                throw new RuntimeException('Please enter a valid email address.');
            }

            $check = $pdo->prepare("
                SELECT id
                FROM users
                WHERE username = ?
                LIMIT 1
            ");

            $check->execute([$username]);

            if ($check->fetch()) {
                throw new RuntimeException('Username is already being used.');
            }

            if ($studentNo !== '') {
                $check = $pdo->prepare("
                    SELECT id
                    FROM users
                    WHERE student_no = ?
                    LIMIT 1
                ");

                $check->execute([$studentNo]);

                if ($check->fetch()) {
                    throw new RuntimeException('Student number is already being used.');
                }
            }

            $stmt = $pdo->prepare("
                INSERT INTO users
                    (
                        student_no,
                        username,
                        password_hash,
                        role,
                        full_name,
                        email,
                        status,
                        program,
                        section
                    )
                VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?)
            ");

            $stmt->execute([
                $studentNo !== '' ? $studentNo : null,
                $username,
                password_hash($password, PASSWORD_DEFAULT),
                $userRole,
                $fullName,
                $email !== '' ? $email : null,
                $userRole === 'student' ? $program : null,
                $userRole === 'student' ? $section : null
            ]);

            flashMessage('success', ucfirst($userRole) . ' account added successfully.');

        } catch (Throwable $ex) {
            flashMessage('error', $ex->getMessage());
        }

        goToPage($returnPage);
    }

    /* UPDATE STUDENT OR INSTRUCTOR */

    if ($action === 'update_user') {
        $userId = (int)($_POST['user_id'] ?? 0);
        $userRole = strtolower(trim($_POST['role'] ?? ''));

        $studentNo = trim($_POST['student_no'] ?? '');
        $fullName = trim($_POST['full_name'] ?? '');
        $username = trim($_POST['username'] ?? '');
        $email = trim($_POST['email'] ?? '');
        $program = trim($_POST['program'] ?? '');
        $section = trim($_POST['section'] ?? '');
        $status = strtolower(trim($_POST['status'] ?? 'active'));

        $returnPage = $userRole === 'instructor'
            ? 'instructors'
            : 'students';

        try {
            if ($userId <= 0 ||
                !in_array($userRole, ['student', 'instructor'], true)) {
                throw new RuntimeException('Invalid account.');
            }

            if ($fullName === '' || $username === '') {
                throw new RuntimeException('Name and username are required.');
            }

            if (!in_array($status, ['active', 'inactive'], true)) {
                throw new RuntimeException('Invalid account status.');
            }

            if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
                throw new RuntimeException('Please enter a valid email address.');
            }

            $check = $pdo->prepare("
                SELECT id
                FROM users
                WHERE username = ?
                  AND id <> ?
                LIMIT 1
            ");

            $check->execute([$username, $userId]);

            if ($check->fetch()) {
                throw new RuntimeException('Username is already being used.');
            }

            if ($studentNo !== '') {
                $check = $pdo->prepare("
                    SELECT id
                    FROM users
                    WHERE student_no = ?
                      AND id <> ?
                    LIMIT 1
                ");

                $check->execute([$studentNo, $userId]);

                if ($check->fetch()) {
                    throw new RuntimeException('Student number is already being used.');
                }
            }

            $stmt = $pdo->prepare("
                UPDATE users
                SET student_no = ?,
                    full_name = ?,
                    username = ?,
                    email = ?,
                    program = ?,
                    section = ?,
                    status = ?
                WHERE id = ?
                  AND LOWER(role) = ?
            ");

            $stmt->execute([
                $studentNo !== '' ? $studentNo : null,
                $fullName,
                $username,
                $email !== '' ? $email : null,
                $userRole === 'student' ? $program : null,
                $userRole === 'student' ? $section : null,
                $status,
                $userId,
                $userRole
            ]);

            flashMessage('success', 'Account information updated successfully.');

        } catch (Throwable $ex) {
            flashMessage('error', $ex->getMessage());
        }

        goToPage($returnPage);
    }

    /* DELETE STUDENT OR INSTRUCTOR */

    if ($action === 'delete_user') {
        $userId = (int)($_POST['user_id'] ?? 0);
        $userRole = strtolower(trim($_POST['role'] ?? ''));

        $returnPage = $userRole === 'instructor'
            ? 'instructors'
            : 'students';

        if (
            $userId <= 0 ||
            !in_array($userRole, ['student', 'instructor'], true)
        ) {
            flashMessage('error', 'Invalid account selected.');
            goToPage($returnPage);
        }

        $stmt = $pdo->prepare("
            DELETE FROM users
            WHERE id = ?
              AND LOWER(role) = ?
        ");

        $stmt->execute([$userId, $userRole]);

        if ($stmt->rowCount() > 0) {
            flashMessage('success', ucfirst($userRole) . ' account deleted successfully.');
        } else {
            flashMessage('error', 'Account not found.');
        }

        goToPage($returnPage);
    }

    /* ADD SUBJECT */

    if ($action === 'add_subject') {
        $code = strtoupper(trim($_POST['code'] ?? ''));
        $title = trim($_POST['title'] ?? '');
        $units = (int)($_POST['units'] ?? 3);
        $prerequisite = trim($_POST['prerequisite'] ?? '');
        $yearLevel = trim($_POST['year_level'] ?? '');
        $semester = trim($_POST['semester'] ?? '');

        try {
            if ($code === '' || $title === '') {
                throw new RuntimeException('Subject code and title are required.');
            }

            if ($units < 1 || $units > 10) {
                throw new RuntimeException('Units must be between 1 and 10.');
            }

            $check = $pdo->prepare("
                SELECT id FROM subjects WHERE code = ? LIMIT 1
            ");

            $check->execute([$code]);

            if ($check->fetch()) {
                throw new RuntimeException('Subject code already exists.');
            }

            $stmt = $pdo->prepare("
                INSERT INTO subjects
                    (code, title, units, prerequisite, year_level, semester)
                VALUES (?, ?, ?, ?, ?, ?)
            ");

            $stmt->execute([
                $code,
                $title,
                $units,
                $prerequisite !== '' ? $prerequisite : null,
                $yearLevel !== '' ? $yearLevel : null,
                $semester !== '' ? $semester : null
            ]);

            flashMessage('success', 'Subject added successfully.');

        } catch (Throwable $ex) {
            flashMessage('error', $ex->getMessage());
        }

        goToPage('subjects');
    }

    /* UPDATE SUBJECT */

    if ($action === 'update_subject') {
        $subjectId = (int)($_POST['subject_id'] ?? 0);
        $code = strtoupper(trim($_POST['code'] ?? ''));
        $title = trim($_POST['title'] ?? '');
        $units = (int)($_POST['units'] ?? 3);
        $prerequisite = trim($_POST['prerequisite'] ?? '');
        $yearLevel = trim($_POST['year_level'] ?? '');
        $semester = trim($_POST['semester'] ?? '');

        try {
            if ($subjectId <= 0 || $code === '' || $title === '') {
                throw new RuntimeException('Please complete the subject information.');
            }

            if ($units < 1 || $units > 10) {
                throw new RuntimeException('Units must be between 1 and 10.');
            }

            $check = $pdo->prepare("
                SELECT id
                FROM subjects
                WHERE code = ?
                  AND id <> ?
                LIMIT 1
            ");

            $check->execute([$code, $subjectId]);

            if ($check->fetch()) {
                throw new RuntimeException('Subject code already exists.');
            }

            $stmt = $pdo->prepare("
                UPDATE subjects
                SET code = ?,
                    title = ?,
                    units = ?,
                    prerequisite = ?,
                    year_level = ?,
                    semester = ?
                WHERE id = ?
            ");

            $stmt->execute([
                $code,
                $title,
                $units,
                $prerequisite !== '' ? $prerequisite : null,
                $yearLevel !== '' ? $yearLevel : null,
                $semester !== '' ? $semester : null,
                $subjectId
            ]);

            flashMessage('success', 'Subject updated successfully.');

        } catch (Throwable $ex) {
            flashMessage('error', $ex->getMessage());
        }

        goToPage('subjects');
    }

    /* DELETE SUBJECT */

    if ($action === 'delete_subject') {
        $subjectId = (int)($_POST['subject_id'] ?? 0);

        try {
            $stmt = $pdo->prepare("
                DELETE FROM subjects
                WHERE id = ?
            ");

            $stmt->execute([$subjectId]);

            flashMessage(
                $stmt->rowCount() > 0 ? 'success' : 'error',
                $stmt->rowCount() > 0
                    ? 'Subject deleted successfully.'
                    : 'Subject not found.'
            );

        } catch (PDOException $ex) {
            flashMessage(
                'error',
                'This subject may already be used in student grades or assignments. Remove its related records first.'
            );
        }

        goToPage('subjects');
    }

    /* UPDATE STUDENT SECTION */

    if ($action === 'update_section') {
        $studentId = (int)($_POST['student_id'] ?? 0);
        $section = trim($_POST['section'] ?? '');

        if ($studentId <= 0 || $section === '') {
            flashMessage('error', 'Please enter a valid section.');
            goToPage('sections');
        }

        if (mb_strlen($section) > 100) {
            flashMessage('error', 'Section must not exceed 100 characters.');
            goToPage('sections');
        }

        $stmt = $pdo->prepare("
            UPDATE users
            SET section = ?
            WHERE id = ?
              AND LOWER(role) = 'student'
        ");

        $stmt->execute([$section, $studentId]);

        flashMessage('success', 'Student section saved successfully.');
        goToPage('sections');
    }

    /* RENAME SECTION */

    if ($action === 'rename_section') {
        $oldSection = trim($_POST['old_section'] ?? '');
        $newSection = trim($_POST['new_section'] ?? '');

        if ($oldSection === '' || $newSection === '') {
            flashMessage('error', 'Please enter the section name.');
            goToPage('sections');
        }

        if (mb_strlen($newSection) > 100) {
            flashMessage('error', 'Section must not exceed 100 characters.');
            goToPage('sections');
        }

        $stmt = $pdo->prepare("
            UPDATE users
            SET section = ?
            WHERE LOWER(role) = 'student'
              AND section = ?
        ");

        $stmt->execute([$newSection, $oldSection]);

        flashMessage('success', 'Section name updated successfully.');
        goToPage('sections');
    }

    /* REMOVE SECTION FROM STUDENTS */

    if ($action === 'delete_section') {
        $section = trim($_POST['section'] ?? '');

        $stmt = $pdo->prepare("
            UPDATE users
            SET section = NULL
            WHERE LOWER(role) = 'student'
              AND section = ?
        ");

        $stmt->execute([$section]);

        flashMessage('success', 'Section removed from student records.');
        goToPage('sections');
    }
}

/* =========================================================
   DASHBOARD COUNTS
========================================================= */

$totalStudents = (int)$pdo->query("
    SELECT COUNT(*)
    FROM users
    WHERE LOWER(role) = 'student'
")->fetchColumn();

$totalInstructors = (int)$pdo->query("
    SELECT COUNT(*)
    FROM users
    WHERE LOWER(role) = 'instructor'
")->fetchColumn();

$totalSubjects = (int)$pdo->query("
    SELECT COUNT(*) FROM subjects
")->fetchColumn();

$totalSections = (int)$pdo->query("
    SELECT COUNT(DISTINCT TRIM(section))
    FROM users
    WHERE LOWER(role) = 'student'
      AND section IS NOT NULL
      AND TRIM(section) <> ''
")->fetchColumn();

/* =========================================================
   SEARCH
========================================================= */

$search = trim($_GET['search'] ?? '');

/* STUDENTS */

$studentSql = "
    SELECT id, student_no, full_name, username, email,
           program, section, status, created_at
    FROM users
    WHERE LOWER(role) = 'student'
";

$studentParams = [];

if ($search !== '' && ($_GET['page'] ?? '') === 'students') {
    $studentSql .= "
        AND (
            full_name LIKE ?
            OR student_no LIKE ?
            OR username LIKE ?
            OR program LIKE ?
            OR section LIKE ?
        )
    ";

    $term = '%' . $search . '%';

    $studentParams = [
        $term, $term, $term, $term, $term
    ];
}

$studentSql .= " ORDER BY full_name ASC";

$stmt = $pdo->prepare($studentSql);
$stmt->execute($studentParams);
$students = $stmt->fetchAll(PDO::FETCH_ASSOC);

/* INSTRUCTORS */

$instructorSql = "
    SELECT id, student_no, full_name, username, email,
           status, created_at
    FROM users
    WHERE LOWER(role) = 'instructor'
";

$instructorParams = [];

if ($search !== '' && ($_GET['page'] ?? '') === 'instructors') {
    $instructorSql .= "
        AND (
            full_name LIKE ?
            OR username LIKE ?
            OR student_no LIKE ?
        )
    ";

    $term = '%' . $search . '%';
    $instructorParams = [$term, $term, $term];
}

$instructorSql .= " ORDER BY full_name ASC";

$stmt = $pdo->prepare($instructorSql);
$stmt->execute($instructorParams);
$instructors = $stmt->fetchAll(PDO::FETCH_ASSOC);

/* SUBJECTS */

$subjectSql = "
    SELECT id, code, title, units, prerequisite, year_level, semester
    FROM subjects
";

$subjectParams = [];

if ($search !== '' && ($_GET['page'] ?? '') === 'subjects') {
    $subjectSql .= "
        WHERE code LIKE ?
           OR title LIKE ?
           OR year_level LIKE ?
           OR semester LIKE ?
    ";

    $term = '%' . $search . '%';
    $subjectParams = [$term, $term, $term, $term];
}

$subjectSql .= " ORDER BY year_level ASC, semester ASC, code ASC";

$stmt = $pdo->prepare($subjectSql);
$stmt->execute($subjectParams);
$subjects = $stmt->fetchAll(PDO::FETCH_ASSOC);

/* SECTIONS */

$sections = $pdo->query("
    SELECT
        TRIM(section) AS section,
        COUNT(*) AS total_students
    FROM users
    WHERE LOWER(role) = 'student'
      AND section IS NOT NULL
      AND TRIM(section) <> ''
    GROUP BY TRIM(section)
    ORDER BY TRIM(section) ASC
")->fetchAll(PDO::FETCH_ASSOC);

/* STUDENTS FOR SECTION PAGE */

$sectionStudents = $pdo->query("
    SELECT id, student_no, full_name, program, section
    FROM users
    WHERE LOWER(role) = 'student'
    ORDER BY
        CASE
            WHEN section IS NULL OR TRIM(section) = '' THEN 1
            ELSE 0
        END,
        section ASC,
        full_name ASC
")->fetchAll(PDO::FETCH_ASSOC);

/* RECENT STUDENTS */

$recentStudents = $pdo->query("
    SELECT student_no, full_name, program, section, created_at
    FROM users
    WHERE LOWER(role) = 'student'
    ORDER BY created_at DESC
    LIMIT 5
")->fetchAll(PDO::FETCH_ASSOC);

/* =========================================================
   PAGE AND PROFILE DISPLAY
========================================================= */

$activePage = $_GET['page'] ?? 'overview';

$allowedPages = [
    'overview',
    'students',
    'instructors',
    'subjects',
    'sections'
];

if (!in_array($activePage, $allowedPages, true)) {
    $activePage = 'overview';
}

$message = $_SESSION['registrar_message'] ?? null;
unset($_SESSION['registrar_message']);

$displayName = $profileUser['full_name']
    ?: ($_SESSION['full_name'] ?? 'Registrar');

$profilePicture = $profileUser['profile_picture'] ?? '';

$profilePictureUrl = (
    $profilePicture !== '' &&
    is_file(__DIR__ . '/' . $profilePicture)
) ? $profilePicture : '';

$avatarInitial = strtoupper(substr($displayName, 0, 1));

?>

<!DOCTYPE html>
<html lang="en">

<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">

<title>Registrar Dashboard | BCC</title>

<style>

/* GENERAL */

* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
}

body {
    font-family: Arial, Helvetica, sans-serif;
    background: #4C0808;
    color: #282828;
    min-height: 100vh;
}

.wrap {
    max-width: 1200px;
    margin: auto;
    padding: 25px 20px 50px;
}

/* HEADER */

.header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 15px;
    margin-bottom: 25px;
}

.brand {
    display: flex;
    align-items: center;
    gap: 13px;
}

.logo {
    width: 52px;
    height: 52px;
    border-radius: 50%;
    background: #ffffff;
    color: #4C0808;
    border: 3px solid #E8D5A5;
    display: flex;
    justify-content: center;
    align-items: center;
    font-size: 17px;
    font-weight: bold;
    flex-shrink: 0;
}

.brand h1 {
    color: #ffffff;
    font-size: 20px;
}

.brand p {
    color: #E8D5A5;
    font-size: 12px;
    margin-top: 4px;
}

.user-info {
    display: flex;
    align-items: center;
    gap: 15px;
    flex-wrap: wrap;
}

.profile-trigger {
    display: flex;
    align-items: center;
    gap: 10px;
    border: 0;
    background: transparent;
    color: #fff;
    cursor: pointer;
    text-align: left;
    padding: 5px;
    border-radius: 9px;
}

.profile-trigger:hover {
    background: rgba(255,255,255,.10);
}

.profile-avatar {
    width: 45px;
    height: 45px;
    border-radius: 50%;
    object-fit: cover;
    border: 2px solid #E8D5A5;
    background: #ffffff;
    flex-shrink: 0;
}

.profile-initial {
    display: flex;
    align-items: center;
    justify-content: center;
    color: #4C0808;
    font-weight: bold;
}

.user-name {
    color: #ffffff;
    font-size: 14px;
    font-weight: bold;
    max-width: 190px;
    overflow-wrap: anywhere;
}

.role-label {
    color: #E8D5A5;
    font-size: 11px;
    text-transform: uppercase;
    margin-top: 4px;
}

.logout {
    text-decoration: none;
    background: #ffffff;
    color: #4C0808;
    padding: 10px 17px;
    border-radius: 7px;
    font-size: 13px;
    font-weight: bold;
    transition: .2s;
}

.logout:hover {
    background: #E8D5A5;
}

/* NAVIGATION */

.navigation {
    display: flex;
    flex-wrap: wrap;
    gap: 9px;
    margin-bottom: 25px;
    border-bottom: 1px solid rgba(255,255,255,.22);
    padding-bottom: 15px;
}

.nav-link {
    display: inline-block;
    text-decoration: none;
    color: #ffffff;
    padding: 11px 16px;
    border-radius: 7px;
    font-size: 13px;
    transition: .2s;
}

.nav-link:hover,
.nav-link.active {
    background: #ffffff;
    color: #4C0808;
    font-weight: bold;
}

/* WELCOME AND HEADINGS */

.welcome {
    color: #ffffff;
    margin-bottom: 20px;
}

.welcome h2 {
    font-size: 24px;
    margin-bottom: 7px;
}

.welcome p {
    font-size: 13px;
    color: #E8D5A5;
    line-height: 1.6;
}

.page-heading {
    color: #ffffff;
    margin-bottom: 20px;
}

.page-heading h2 {
    font-size: 24px;
    margin-bottom: 7px;
}

.page-heading p {
    color: #E8D5A5;
    font-size: 13px;
    line-height: 1.6;
}

/* CARDS */

.card {
    background: #ffffff;
    border-radius: 12px;
    padding: 22px;
    margin-bottom: 18px;
    box-shadow: 0 5px 18px rgba(0,0,0,.12);
    min-width: 0;
}

.card-title {
    color: #4C0808;
    font-size: 17px;
    font-weight: bold;
    margin-bottom: 18px;
}

/* STATISTICS */

.stats {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 15px;
}

.stat-box {
    background: #FAF7F3;
    border: 1px solid #EFE5D5;
    border-left: 4px solid #4C0808;
    padding: 18px;
    border-radius: 9px;
}

.stat-box b {
    display: block;
    color: #4C0808;
    font-size: 29px;
    margin-bottom: 7px;
}

.stat-box span {
    color: #777777;
    font-size: 12px;
}

/* TABLE */

.table-scroll {
    width: 100%;
    overflow-x: auto;
}

table {
    width: 100%;
    border-collapse: collapse;
    min-width: 700px;
}

th {
    background: #4C0808;
    color: #ffffff;
    padding: 13px 10px;
    text-align: left;
    font-size: 12px;
    font-weight: 600;
}

td {
    padding: 13px 10px;
    border-bottom: 1px solid #EEEEEE;
    font-size: 13px;
    vertical-align: middle;
}

tbody tr:hover {
    background: #FAF7F3;
}

tbody tr:last-child td {
    border-bottom: none;
}

/* FORMS */

.form-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 15px;
}

.form-group {
    margin-bottom: 14px;
}

.form-group label {
    display: block;
    color: #444;
    font-size: 12px;
    font-weight: bold;
    margin: 13px 0 6px;
}

input,
select {
    width: 100%;
    padding: 11px;
    border: 1px solid #ddd;
    border-radius: 7px;
    font-size: 13px;
    outline: none;
    background: #ffffff;
}

input:focus,
select:focus {
    border-color: #4C0808;
}

.btn,
.primary-button,
.secondary-button {
    border: 0;
    border-radius: 7px;
    padding: 11px 16px;
    font-weight: bold;
    cursor: pointer;
    font-size: 13px;
    display: inline-block;
    text-decoration: none;
}

.btn,
.primary-button {
    background: #4C0808;
    color: #ffffff;
}

.btn:hover,
.primary-button:hover {
    background: #6b1111;
}

.btn-danger {
    background: #B42318;
    color: #ffffff;
}

.btn-danger:hover {
    background: #8f1b14;
}

.btn-small {
    padding: 8px 11px;
    font-size: 12px;
}

.secondary-button {
    background: #eeeeee;
    color: #333333;
}

/* FILTER */

.filter-form {
    display: grid;
    grid-template-columns: 1fr auto;
    gap: 10px;
    margin-bottom: 18px;
}

.inline-form {
    display: flex;
    align-items: center;
    gap: 7px;
    min-width: 220px;
}

.inline-form input {
    min-width: 100px;
}

/* BADGES */

.badge {
    display: inline-block;
    padding: 6px 11px;
    border-radius: 50px;
    font-size: 11px;
    font-weight: bold;
    white-space: nowrap;
    background: #F3E6E6;
    color: #4C0808;
}

.badge.active {
    background: #E3F3EA;
    color: #1F7A4D;
}

.badge.inactive {
    background: #FDE8E6;
    color: #B42318;
}

/* SECTION */

.section-heading {
    color: #4C0808;
    font-size: 18px;
    margin: 22px 0 14px;
    border-left: 4px solid #D4AF37;
    padding-left: 12px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
}

.section-count {
    font-size: 12px;
    color: #777777;
    font-weight: normal;
}

/* ALERTS */

.alert {
    padding: 12px 15px;
    border-radius: 7px;
    margin-bottom: 18px;
    font-size: 13px;
}

.alert.success {
    background: #E3F3EA;
    color: #1F7A4D;
}

.alert.error {
    background: #FDE8E6;
    color: #B42318;
}

/* EMPTY */

.empty {
    text-align: center;
    padding: 35px;
    color: #777777;
    background: #FAF7F3;
    border-radius: 8px;
    font-size: 13px;
}

/* PROFILE MODAL */

.profile-modal {
    display: none;
    position: fixed;
    inset: 0;
    z-index: 999;
    background: rgba(0,0,0,.65);
    align-items: center;
    justify-content: center;
    padding: 18px;
}

.profile-modal.show {
    display: flex;
}

.profile-dialog {
    width: 100%;
    max-width: 480px;
    max-height: 92vh;
    overflow-y: auto;
    background: #ffffff;
    border-radius: 14px;
    padding: 25px;
    box-shadow: 0 15px 45px rgba(0,0,0,.25);
}

.profile-dialog h2 {
    color: #4C0808;
    margin-bottom: 6px;
    font-size: 21px;
}

.profile-dialog .subtext {
    color: #777777;
    font-size: 12px;
    margin-bottom: 20px;
}

.profile-form label {
    display: block;
    color: #444444;
    font-weight: bold;
    font-size: 12px;
    margin: 13px 0 6px;
}

.profile-form input[type=text],
.profile-form input[type=password],
.profile-form input[type=file] {
    width: 100%;
    padding: 11px;
    border: 1px solid #dddddd;
    border-radius: 7px;
    font-size: 13px;
    background: #ffffff;
}

.profile-preview {
    width: 90px;
    height: 90px;
    object-fit: cover;
    border-radius: 50%;
    border: 3px solid #E8D5A5;
    display: block;
    margin: 0 auto 12px;
    background: #f5f5f5;
}

.profile-actions {
    display: flex;
    justify-content: flex-end;
    gap: 9px;
    margin-top: 20px;
}

.action-stack {
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
}

/* FOOTER */

.footer {
    text-align: center;
    color: #E8D5A5;
    font-size: 11px;
    margin-top: 25px;
    line-height: 1.7;
}

/* RESPONSIVE */

@media(max-width: 850px) {
    .stats {
        grid-template-columns: repeat(2, 1fr);
    }
}

@media(max-width: 700px) {
    .wrap {
        padding: 18px 12px 35px;
    }

    .header {
        align-items: flex-start;
    }

    .brand h1 {
        font-size: 16px;
    }

    .welcome h2,
    .page-heading h2 {
        font-size: 20px;
    }

    .stats {
        grid-template-columns: 1fr;
        gap: 10px;
    }

    .stat-box {
        padding: 15px;
    }

    .stat-box b {
        font-size: 24px;
    }

    .card {
        padding: 16px;
    }

    .user-info {
        width: 100%;
        justify-content: space-between;
    }

    .form-grid,
    .filter-form {
        grid-template-columns: 1fr;
    }

    .navigation {
        gap: 5px;
    }

    .nav-link {
        padding: 10px 11px;
        font-size: 12px;
    }

    .profile-dialog {
        padding: 20px;
    }

    .inline-form {
        min-width: 210px;
    }
}

</style>
</head>

<body>

<div class="wrap">

    <!-- HEADER -->

    <header class="header">

        <div class="brand">

            <div class="logo">BCC</div>

            <div>
                <h1>Subject Checklist</h1>
                <p>Binangonan Catholic College</p>
            </div>

        </div>

        <div class="user-info">

            <button
                type="button"
                class="profile-trigger"
                id="openProfile"
                title="Edit your profile"
            >

                <?php if ($profilePictureUrl): ?>

                    <img
                        src="<?= e($profilePictureUrl) ?>"
                        class="profile-avatar"
                        alt="Profile picture"
                    >

                <?php else: ?>

                    <span class="profile-avatar profile-initial">
                        <?= e($avatarInitial) ?>
                    </span>

                <?php endif; ?>

                <span>
                    <span class="user-name">
                        <?= e($displayName) ?>
                    </span>

                    <span class="role-label" style="display:block;">
                        Registrar Account
                    </span>
                </span>

            </button>

            <a
                href="logout.php"
                class="logout"
                onclick="return confirm('Are you sure you want to log out?')"
            >
                Log Out
            </a>

        </div>

    </header>

    <!-- CLICKABLE NAVIGATION -->

    <nav class="navigation">

        <a
            href="registrar.php?page=overview"
            class="nav-link <?= $activePage === 'overview' ? 'active' : '' ?>"
        >
            Overview
        </a>

        <a
            href="registrar.php?page=students"
            class="nav-link <?= $activePage === 'students' ? 'active' : '' ?>"
        >
            Student Records
        </a>

        <a
            href="registrar.php?page=instructors"
            class="nav-link <?= $activePage === 'instructors' ? 'active' : '' ?>"
        >
            Instructor Records
        </a>

        <a
            href="registrar.php?page=program_heads"
            class="nav-link <?= $activePage === 'program_heads' ? 'active' : '' ?>"
        >
            Program Head Records
        </a>

        <a
            href="registrar.php?page=subjects"
            class="nav-link <?= $activePage === 'subjects' ? 'active' : '' ?>"
        >
            Subject Management
        </a>

        <a
            href="registrar.php?page=sections"
            class="nav-link <?= $activePage === 'sections' ? 'active' : '' ?>"
        >
            Section Management
        </a>

    </nav>

    <!-- FLASH MESSAGE -->

    <?php if ($message): ?>

        <div class="alert <?= e($message['type']) ?>">
            <?= e($message['message']) ?>
        </div>

    <?php endif; ?>

    <?php if ($profileMessage): ?>

        <div class="alert success">
            <?= e($profileMessage) ?>
        </div>

    <?php endif; ?>

    <?php if ($profileError): ?>

        <div class="alert error">
            <?= e($profileError) ?>
        </div>

    <?php endif; ?>

    <main>

        <?php if ($activePage === 'overview'): ?>

            <section class="welcome">
                <h2>Welcome, <?= e($displayName) ?>!</h2>
                <p>
                    Manage student records, instructor accounts,
                    Program Head accounts, and academic information.
                </p>
            </section>

            <section class="stats">

                <div class="stat-box">
                    <b><?= number_format($totalStudents) ?></b>
                    <span>Registered Students</span>
                </div>

                <div class="stat-box">
                    <b><?= number_format($totalInstructors) ?></b>
                    <span>Instructor Accounts</span>
                </div>

                <div class="stat-box">
                    <b><?= number_format($totalProgramHeads) ?></b>
                    <span>Program Head Accounts</span>
                </div>

                <div class="stat-box">
                    <b><?= number_format($totalSubjects) ?></b>
                    <span>Total Subjects</span>
                </div>

            </section>

            <div class="card" style="margin-top:20px;">

                <h3 class="card-title">Account Management</h3>

                <div class="form-grid">

                    <div>
                        <h3 class="section-heading">Students</h3>
                        <p style="font-size:13px;color:#777;margin-bottom:15px;">
                            View and manage registered student accounts.
                        </p>

                        <a href="registrar.php?page=students"
                           class="primary-button">
                            Manage Students
                        </a>
                    </div>

                    <div>
                        <h3 class="section-heading">Instructors</h3>
                        <p style="font-size:13px;color:#777;margin-bottom:15px;">
                            Create and manage instructor accounts.
                        </p>

                        <a href="registrar.php?page=instructors"
                           class="primary-button">
                            Manage Instructors
                        </a>
                    </div>

                    <div>
                        <h3 class="section-heading">Program Heads</h3>
                        <p style="font-size:13px;color:#777;margin-bottom:15px;">
                            Create and manage Program Head accounts.
                        </p>

                        <a href="registrar.php?page=program_heads"
                           class="primary-button">
                            Manage Program Heads
                        </a>
                    </div>

                    <div>
                        <h3 class="section-heading">Subjects</h3>
                        <p style="font-size:13px;color:#777;margin-bottom:15px;">
                            Manage subjects and academic information.
                        </p>

                        <a href="registrar.php?page=subjects"
                           class="primary-button">
                            Manage Subjects
                        </a>
                    </div>

                </div>

            </div>

            <div class="card">

                <h3 class="card-title">Recently Registered Students</h3>

                <?php if (empty($recentStudents)): ?>

                    <div class="empty">
                        No registered students yet.
                    </div>

                <?php else: ?>

                    <div class="table-scroll">

                        <table>

                            <thead>
                                <tr>
                                    <th>Student Number</th>
                                    <th>Full Name</th>
                                    <th>Program</th>
                                    <th>Section</th>
                                    <th>Date Registered</th>
                                </tr>
                            </thead>

                            <tbody>

                                <?php foreach ($recentStudents as $student): ?>

                                    <tr>

                                        <td>
                                            <?= e($student['student_no'] ?: 'N/A') ?>
                                        </td>

                                        <td>
                                            <?= e($student['full_name']) ?>
                                        </td>

                                        <td>
                                            <?= e($student['program'] ?: 'N/A') ?>
                                        </td>

                                        <td>
                                            <?= e($student['section'] ?: 'Not Assigned') ?>
                                        </td>

                                        <td>
                                            <?= e(
                                                !empty($student['created_at'])
                                                ? date('M d, Y', strtotime($student['created_at']))
                                                : 'N/A'
                                            ) ?>
                                        </td>

                                    </tr>

                                <?php endforeach; ?>

                            </tbody>

                        </table>

                    </div>

                <?php endif; ?>

            </div>

        <?php elseif ($activePage === 'students'): ?>

            <section class="page-heading">

                <h2>Student Records</h2>

                <p>
                    Create, view, edit, and delete student accounts.
                </p>

            </section>

            <div class="card">

                <h3 class="card-title">Create Student Account</h3>

                <form method="POST" action="registrar.php?page=students">

                    <input type="hidden" name="csrf_token"
                           value="<?= e($csrfToken) ?>">

                    <input type="hidden" name="action" value="add_user">

                    <input type="hidden" name="role" value="student">

                    <div class="form-grid">

                        <div class="form-group">
                            <label>Student Number</label>
                            <input
                                type="text"
                                name="student_no"
                                placeholder="Enter student number"
                                required
                            >
                        </div>

                        <div class="form-group">
                            <label>Full Name</label>
                            <input
                                type="text"
                                name="full_name"
                                placeholder="Enter full name"
                                required
                            >
                        </div>

                        <div class="form-group">
                            <label>Username</label>
                            <input
                                type="text"
                                name="username"
                                placeholder="Create username"
                                required
                            >
                        </div>

                        <div class="form-group">
                            <label>Email Address</label>
                            <input
                                type="email"
                                name="email"
                                placeholder="Enter email address"
                            >
                        </div>

                        <div class="form-group">
                            <label>Password</label>
                            <input
                                type="password"
                                name="password"
                                placeholder="Minimum 6 characters"
                                minlength="6"
                                required
                            >
                        </div>

                        <div class="form-group">
                            <label>Program</label>
                            <input
                                type="text"
                                name="program"
                                placeholder="Example: BS Information Technology"
                            >
                        </div>

                        <div class="form-group">
                            <label>Section</label>
                            <input
                                type="text"
                                name="section"
                                placeholder="Example: BSIT 1A"
                            >
                        </div>

                    </div>

                    <button type="submit" class="primary-button">
                        Create Student Account
                    </button>

                </form>

            </div>

            <div class="card">

                <h3 class="card-title">Registered Students</h3>

                <form method="GET" class="filter-form">

                    <input type="hidden" name="page" value="students">

                    <input
                        type="text"
                        name="search"
                        placeholder="Search student name, number, program, or section..."
                        value="<?= e(
                            $activePage === 'students' ? $search : ''
                        ) ?>"
                    >

                    <button type="submit" class="primary-button">
                        Search
                    </button>

                </form>

                <?php if (empty($students)): ?>

                    <div class="empty">
                        No student records found.
                    </div>

                <?php else: ?>

                    <div class="table-scroll">

                        <table>

                            <thead>
                                <tr>
                                    <th>Student Number</th>
                                    <th>Full Name</th>
                                    <th>Username</th>
                                    <th>Email</th>
                                    <th>Program</th>
                                    <th>Section</th>
                                    <th>Status</th>
                                    <th>Actions</th>
                                </tr>
                            </thead>

                            <tbody>

                                <?php foreach ($students as $student): ?>

                                    <tr>

                                        <td>
                                            <?= e($student['student_no'] ?: 'N/A') ?>
                                        </td>

                                        <td>
                                            <?= e($student['full_name']) ?>
                                        </td>

                                        <td>
                                            <?= e($student['username']) ?>
                                        </td>

                                        <td>
                                            <?= e($student['email'] ?: 'N/A') ?>
                                        </td>

                                        <td>
                                            <?= e($student['program'] ?: 'N/A') ?>
                                        </td>

                                        <td>
                                            <?= e($student['section'] ?: 'Not Assigned') ?>
                                        </td>

                                        <td>

                                            <span class="badge <?= e(
                                                strtolower($student['status'] ?? 'active')
                                            ) ?>">

                                                <?= e(
                                                    ucfirst($student['status'] ?? 'Active')
                                                ) ?>

                                            </span>

                                        </td>

                                        <td>

                                            <div class="action-stack">

                                                <button
                                                    type="button"
                                                    class="btn btn-small"
                                                    onclick="openEditModal(
                                                        <?= (int)$student['id'] ?>,
                                                        'student'
                                                    )"
                                                >
                                                    Edit
                                                </button>

                                                <form
                                                    method="POST"
                                                    action="registrar.php?page=students"
                                                    onsubmit="return confirm('Are you sure you want to delete this student account?');"
                                                >

                                                    <input
                                                        type="hidden"
                                                        name="csrf_token"
                                                        value="<?= e($csrfToken) ?>"
                                                    >

                                                    <input
                                                        type="hidden"
                                                        name="action"
                                                        value="delete_user"
                                                    >

                                                    <input
                                                        type="hidden"
                                                        name="user_id"
                                                        value="<?= (int)$student['id'] ?>"
                                                    >

                                                    <input
                                                        type="hidden"
                                                        name="role"
                                                        value="student"
                                                    >

                                                    <button
                                                        type="submit"
                                                        class="btn btn-danger btn-small"
                                                    >
                                                        Delete
                                                    </button>

                                                </form>

                                            </div>

                                        </td>

                                    </tr>

                                <?php endforeach; ?>

                            </tbody>

                        </table>

                    </div>

                <?php endif; ?>

            </div>

        <?php elseif ($activePage === 'instructors'): ?>

            <section class="page-heading">

                <h2>Instructor Records</h2>

                <p>
                    Create and manage Professor or Instructor accounts.
                </p>

            </section>

            <div class="card">

                <h3 class="card-title">Create Instructor Account</h3>

                <form method="POST" action="registrar.php?page=instructors">

                    <input type="hidden" name="csrf_token"
                           value="<?= e($csrfToken) ?>">

                    <input type="hidden" name="action" value="add_user">

                    <input type="hidden" name="role" value="instructor">

                    <div class="form-grid">

                        <div class="form-group">
                            <label>Employee Number</label>
                            <input
                                type="text"
                                name="student_no"
                                placeholder="Enter employee number"
                            >
                        </div>

                        <div class="form-group">
                            <label>Full Name</label>
                            <input
                                type="text"
                                name="full_name"
                                placeholder="Enter instructor full name"
                                required
                            >
                        </div>

                        <div class="form-group">
                            <label>Username</label>
                            <input
                                type="text"
                                name="username"
                                placeholder="Create username"
                                required
                            >
                        </div>

                        <div class="form-group">
                            <label>Email Address</label>
                            <input
                                type="email"
                                name="email"
                                placeholder="Enter email address"
                            >
                        </div>

                        <div class="form-group">
                            <label>Password</label>
                            <input
                                type="password"
                                name="password"
                                minlength="6"
                                placeholder="Minimum 6 characters"
                                required
                            >
                        </div>

                    </div>

                    <button type="submit" class="primary-button">
                        Create Instructor Account
                    </button>

                </form>

            </div>

            <div class="card">

                <h3 class="card-title">Registered Instructors</h3>

                <form method="GET" class="filter-form">

                    <input type="hidden" name="page" value="instructors">

                    <input
                        type="text"
                        name="search"
                        placeholder="Search instructor..."
                        value="<?= e(
                            $activePage === 'instructors' ? $search : ''
                        ) ?>"
                    >

                    <button type="submit" class="primary-button">
                        Search
                    </button>

                </form>

                <?php if (empty($instructors)): ?>

                    <div class="empty">
                        No instructor accounts found.
                    </div>

                <?php else: ?>

                    <div class="table-scroll">

                        <table>

                            <thead>
                                <tr>
                                    <th>Employee Number</th>
                                    <th>Full Name</th>
                                    <th>Username</th>
                                    <th>Email</th>
                                    <th>Status</th>
                                    <th>Actions</th>
                                </tr>
                            </thead>

                            <tbody>

                                <?php foreach ($instructors as $instructor): ?>

                                    <tr>

                                        <td>
                                            <?= e($instructor['student_no'] ?: 'N/A') ?>
                                        </td>

                                        <td>
                                            <?= e($instructor['full_name']) ?>
                                        </td>

                                        <td>
                                            <?= e($instructor['username']) ?>
                                        </td>

                                        <td>
                                            <?= e($instructor['email'] ?: 'N/A') ?>
                                        </td>

                                        <td>

                                            <span class="badge <?= e(
                                                strtolower($instructor['status'] ?? 'active')
                                            ) ?>">

                                                <?= e(
                                                    ucfirst($instructor['status'] ?? 'Active')
                                                ) ?>

                                            </span>

                                        </td>

                                        <td>

                                            <div class="action-stack">

                                                <button
                                                    type="button"
                                                    class="btn btn-small"
                                                    onclick="openEditModal(
                                                        <?= (int)$instructor['id'] ?>,
                                                        'instructor'
                                                    )"
                                                >
                                                    Edit
                                                </button>

                                                <form
                                                    method="POST"
                                                    action="registrar.php?page=instructors"
                                                    onsubmit="return confirm('Delete this instructor account?');"
                                                >

                                                    <input
                                                        type="hidden"
                                                        name="csrf_token"
                                                        value="<?= e($csrfToken) ?>"
                                                    >

                                                    <input
                                                        type="hidden"
                                                        name="action"
                                                        value="delete_user"
                                                    >

                                                    <input
                                                        type="hidden"
                                                        name="user_id"
                                                        value="<?= (int)$instructor['id'] ?>"
                                                    >

                                                    <input
                                                        type="hidden"
                                                        name="role"
                                                        value="instructor"
                                                    >

                                                    <button
                                                        type="submit"
                                                        class="btn btn-danger btn-small"
                                                    >
                                                        Delete
                                                    </button>

                                                </form>

                                            </div>

                                        </td>

                                    </tr>

                                <?php endforeach; ?>

                            </tbody>

                        </table>

                    </div>

                <?php endif; ?>

            </div>

        <?php elseif ($activePage === 'program_heads'): ?>

        <!-- =================================================
             PROGRAM HEAD RECORDS
        ================================================== -->

        <div class="page-heading">
            <h2>Program Head Records</h2>
            <p>Manage Program Head accounts.</p>
        </div>

        <div class="card">
            <div class="card-title">Add New Program Head</div>

            <form method="POST">
                <input type="hidden" name="action" value="add_user">
                <input type="hidden" name="role" value="program_head">
                <input type="hidden" name="csrf_token"
                       value="<?= e($csrfToken) ?>">

                <div class="form-grid">

                    <div class="form-group">
                        <label>Employee Number</label>
                        <input type="text" name="student_no"
                               placeholder="Enter employee number" required>
                    </div>

                    <div class="form-group">
                        <label>Full Name</label>
                        <input type="text" name="full_name"
                               placeholder="Enter full name" required>
                    </div>

                    <div class="form-group">
                        <label>Username</label>
                        <input type="text" name="username"
                               placeholder="Enter username" required>
                    </div>

                    <div class="form-group">
                        <label>Email</label>
                        <input type="email" name="email"
                               placeholder="Enter email address" required>
                    </div>

                    <div class="form-group">
                        <label>Password</label>
                        <input type="password" name="password"
                               minlength="6" placeholder="Minimum 6 characters"
                               required>
                    </div>

                    <div class="form-group">
                        <label>Program</label>
                        <input type="text" name="program"
                               placeholder="Enter assigned program" required>
                    </div>

                </div>

                <button type="submit" class="btn">
                    Add Program Head
                </button>
            </form>
        </div>

        <div class="card">
            <div class="card-title">Registered Program Heads</div>

            <?php if (empty($programHeads)): ?>

                <div class="empty">
                    No Program Head accounts found.
                </div>

            <?php else: ?>

                <div class="table-scroll">
                    <table>
                        <thead>
                            <tr>
                                <th>Employee Number</th>
                                <th>Full Name</th>
                                <th>Username</th>
                                <th>Email</th>
                                <th>Program</th>
                                <th>Actions</th>
                            </tr>
                        </thead>

                        <tbody>
                            <?php foreach ($programHeads as $head): ?>
                                <tr>
                                    <td><?= e($head['student_no'] ?: 'N/A') ?></td>
                                    <td><?= e($head['full_name']) ?></td>
                                    <td><?= e($head['username']) ?></td>
                                    <td><?= e($head['email']) ?></td>
                                    <td><?= e($head['program'] ?: 'Not assigned') ?></td>

                                    <td>
                                        <button
                                            type="button"
                                            class="btn btn-small"
                                            onclick="toggleEdit('head-<?= (int)$head['id'] ?>')">
                                            Edit
                                        </button>

                                        <form method="POST"
                                              style="display:inline;"
                                              onsubmit="return confirm('Delete this Program Head account?');">

                                            <input type="hidden" name="action"
                                                   value="delete_user">

                                            <input type="hidden" name="user_id"
                                                   value="<?= (int)$head['id'] ?>">

                                            <input type="hidden" name="csrf_token"
                                                   value="<?= e($csrfToken) ?>">

                                            <button type="submit"
                                                    class="btn btn-danger btn-small">
                                                Delete
                                            </button>
                                        </form>
                                    </td>
                                </tr>

                                <tr id="head-<?= (int)$head['id'] ?>"
                                    class="edit-row"
                                    style="display:none;">

                                    <td colspan="6">
                                        <form method="POST">
                                            <input type="hidden" name="action"
                                                   value="update_user">

                                            <input type="hidden" name="user_id"
                                                   value="<?= (int)$head['id'] ?>">

                                            <input type="hidden" name="role"
                                                   value="program_head">

                                            <input type="hidden" name="csrf_token"
                                                   value="<?= e($csrfToken) ?>">

                                            <div class="form-grid">

                                                <div class="form-group">
                                                    <label>Employee Number</label>
                                                    <input type="text"
                                                           name="student_no"
                                                           value="<?= e($head['student_no']) ?>"
                                                           required>
                                                </div>

                                                <div class="form-group">
                                                    <label>Full Name</label>
                                                    <input type="text"
                                                           name="full_name"
                                                           value="<?= e($head['full_name']) ?>"
                                                           required>
                                                </div>

                                                <div class="form-group">
                                                    <label>Username</label>
                                                    <input type="text"
                                                           name="username"
                                                           value="<?= e($head['username']) ?>"
                                                           required>
                                                </div>

                                                <div class="form-group">
                                                    <label>Email</label>
                                                    <input type="email"
                                                           name="email"
                                                           value="<?= e($head['email']) ?>"
                                                           required>
                                                </div>

                                                <div class="form-group">
                                                    <label>Program</label>
                                                    <input type="text"
                                                           name="program"
                                                           value="<?= e($head['program']) ?>">
                                                </div>

                                            </div>

                                            <button type="submit" class="btn">
                                                Save Changes
                                            </button>
                                        </form>
                                    </td>
                                </tr>

                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>

            <?php endif; ?>
        </div>


    <!-- =================================================
         SUBJECT MANAGEMENT
    ================================================== -->

    <?php elseif ($activePage === 'subjects'): ?>

        <div class="page-heading">
            <h2>Subject Management</h2>
            <p>Add and manage the subjects offered by the college.</p>
        </div>

        <div class="card">
            <div class="card-title">Add New Subject</div>

            <form method="POST">

                <input type="hidden" name="action" value="add_subject">

                <input type="hidden" name="csrf_token"
                       value="<?= e($csrfToken) ?>">

                <div class="form-grid">

                    <div class="form-group">
                        <label>Subject Code</label>
                        <input type="text" name="code"
                               placeholder="Example: IT101" required>
                    </div>

                    <div class="form-group">
                        <label>Subject Title</label>
                        <input type="text" name="title"
                               placeholder="Enter subject title" required>
                    </div>

                    <div class="form-group">
                        <label>Units</label>
                        <input type="number" name="units"
                               min="1" max="10" required>
                    </div>

                    <div class="form-group">
                        <label>Prerequisite</label>
                        <input type="text" name="prerequisite"
                               placeholder="None if not applicable">
                    </div>

                    <div class="form-group">
                        <label>Year Level</label>
                        <select name="year_level" required>
                            <option value="">Select Year Level</option>
                            <option value="1st Year">1st Year</option>
                            <option value="2nd Year">2nd Year</option>
                            <option value="3rd Year">3rd Year</option>
                            <option value="4th Year">4th Year</option>
                        </select>
                    </div>

                    <div class="form-group">
                        <label>Semester</label>
                        <select name="semester" required>
                            <option value="">Select Semester</option>
                            <option value="1st Semester">1st Semester</option>
                            <option value="2nd Semester">2nd Semester</option>
                            <option value="Summer">Summer</option>
                        </select>
                    </div>

                </div>

                <button type="submit" class="btn">
                    Add Subject
                </button>
            </form>
        </div>

        <div class="card">
            <div class="card-title">Subject List</div>

            <?php if (empty($subjects)): ?>

                <div class="empty">No subjects found.</div>

            <?php else: ?>

                <div class="table-scroll">
                    <table>
                        <thead>
                            <tr>
                                <th>Code</th>
                                <th>Subject Title</th>
                                <th>Units</th>
                                <th>Prerequisite</th>
                                <th>Year Level</th>
                                <th>Semester</th>
                                <th>Actions</th>
                            </tr>
                        </thead>

                        <tbody>
                            <?php foreach ($subjects as $subject): ?>

                                <tr>
                                    <td><?= e($subject['code']) ?></td>
                                    <td><?= e($subject['title']) ?></td>
                                    <td><?= e($subject['units']) ?></td>
                                    <td><?= e($subject['prerequisite'] ?: 'None') ?></td>
                                    <td><?= e($subject['year_level']) ?></td>
                                    <td><?= e($subject['semester']) ?></td>

                                    <td>
                                        <button type="button"
                                                class="btn btn-small"
                                                onclick="toggleEdit('subject-<?= (int)$subject['id'] ?>')">
                                            Edit
                                        </button>

                                        <form method="POST"
                                              style="display:inline;"
                                              onsubmit="return confirm('Delete this subject?');">

                                            <input type="hidden" name="action"
                                                   value="delete_subject">

                                            <input type="hidden" name="subject_id"
                                                   value="<?= (int)$subject['id'] ?>">

                                            <input type="hidden" name="csrf_token"
                                                   value="<?= e($csrfToken) ?>">

                                            <button type="submit"
                                                    class="btn btn-danger btn-small">
                                                Delete
                                            </button>
                                        </form>
                                    </td>
                                </tr>

                                <tr id="subject-<?= (int)$subject['id'] ?>"
                                    style="display:none;">

                                    <td colspan="7">
                                        <form method="POST">

                                            <input type="hidden" name="action"
                                                   value="update_subject">

                                            <input type="hidden" name="subject_id"
                                                   value="<?= (int)$subject['id'] ?>">

                                            <input type="hidden" name="csrf_token"
                                                   value="<?= e($csrfToken) ?>">

                                            <div class="form-grid">

                                                <div class="form-group">
                                                    <label>Subject Code</label>
                                                    <input type="text" name="code"
                                                           value="<?= e($subject['code']) ?>"
                                                           required>
                                                </div>

                                                <div class="form-group">
                                                    <label>Subject Title</label>
                                                    <input type="text" name="title"
                                                           value="<?= e($subject['title']) ?>"
                                                           required>
                                                </div>

                                                <div class="form-group">
                                                    <label>Units</label>
                                                    <input type="number" name="units"
                                                           min="1" max="10"
                                                           value="<?= e($subject['units']) ?>"
                                                           required>
                                                </div>

                                                <div class="form-group">
                                                    <label>Prerequisite</label>
                                                    <input type="text" name="prerequisite"
                                                           value="<?= e($subject['prerequisite']) ?>">
                                                </div>

                                                <div class="form-group">
                                                    <label>Year Level</label>
                                                    <select name="year_level" required>
                                                        <?php foreach (['1st Year','2nd Year','3rd Year','4th Year'] as $year): ?>
                                                            <option value="<?= e($year) ?>"
                                                                <?= $subject['year_level'] === $year ? 'selected' : '' ?>>
                                                                <?= e($year) ?>
                                                            </option>
                                                        <?php endforeach; ?>
                                                    </select>
                                                </div>

                                                <div class="form-group">
                                                    <label>Semester</label>
                                                    <select name="semester" required>
                                                        <?php foreach (['1st Semester','2nd Semester','Summer'] as $semester): ?>
                                                            <option value="<?= e($semester) ?>"
                                                                <?= $subject['semester'] === $semester ? 'selected' : '' ?>>
                                                                <?= e($semester) ?>
                                                            </option>
                                                        <?php endforeach; ?>
                                                    </select>
                                                </div>

                                            </div>

                                            <button type="submit" class="btn">
                                                Save Subject Changes
                                            </button>
                                        </form>
                                    </td>
                                </tr>

                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>

            <?php endif; ?>
        </div>


    <!-- =================================================
         SECTION MANAGEMENT
    ================================================== -->

    <?php elseif ($activePage === 'sections'): ?>

        <div class="page-heading">
            <h2>Section Management</h2>
            <p>View and manage student sections.</p>
        </div>

        <div class="card">
            <div class="card-title">Registered Sections</div>

            <?php if (empty($sections)): ?>

                <div class="empty">
                    No sections have been assigned yet.
                </div>

            <?php else: ?>

                <div class="table-scroll">
                    <table>
                        <thead>
                            <tr>
                                <th>Section Name</th>
                                <th>Total Students</th>
                                <th>Action</th>
                            </tr>
                        </thead>

                        <tbody>
                            <?php foreach ($sections as $section): ?>

                                <tr>
                                    <td>
                                        <strong><?= e($section['section']) ?></strong>
                                    </td>

                                    <td>
                                        <?= number_format((int)$section['total_students']) ?>
                                    </td>

                                    <td>
                                        <button type="button"
                                                class="btn btn-small"
                                                onclick="toggleEdit('section-<?= e(md5($section['section'])) ?>')">
                                            Rename
                                        </button>

                                        <form method="POST"
                                              style="display:inline;"
                                              onsubmit="return confirm('Remove this section assignment from all students?');">

                                            <input type="hidden" name="action"
                                                   value="delete_section">

                                            <input type="hidden" name="section"
                                                   value="<?= e($section['section']) ?>">

                                            <input type="hidden" name="csrf_token"
                                                   value="<?= e($csrfToken) ?>">

                                            <button type="submit"
                                                    class="btn btn-danger btn-small">
                                                Remove
                                            </button>
                                        </form>
                                    </td>
                                </tr>

                                <tr id="section-<?= e(md5($section['section'])) ?>"
                                    style="display:none;">

                                    <td colspan="3">
                                        <form method="POST">

                                            <input type="hidden" name="action"
                                                   value="rename_section">

                                            <input type="hidden" name="old_section"
                                                   value="<?= e($section['section']) ?>">

                                            <input type="hidden" name="csrf_token"
                                                   value="<?= e($csrfToken) ?>">

                                            <div class="form-group">
                                                <label>New Section Name</label>
                                                <input type="text" name="new_section"
                                                       value="<?= e($section['section']) ?>"
                                                       required>
                                            </div>

                                            <button type="submit" class="btn">
                                                Save Section Name
                                            </button>
                                        </form>
                                    </td>
                                </tr>

                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>

            <?php endif; ?>
        </div>

        <div class="card">
            <div class="card-title">Students by Section</div>

            <?php if (empty($sectionStudents)): ?>

                <div class="empty">No student records available.</div>

            <?php else: ?>

                <div class="table-scroll">
                    <table>
                        <thead>
                            <tr>
                                <th>Student Number</th>
                                <th>Full Name</th>
                                <th>Program</th>
                                <th>Section</th>
                            </tr>
                        </thead>

                        <tbody>
                            <?php foreach ($sectionStudents as $student): ?>
                                <tr>
                                    <td><?= e($student['student_no'] ?: 'N/A') ?></td>
                                    <td><?= e($student['full_name']) ?></td>
                                    <td><?= e($student['program'] ?: 'Not specified') ?></td>
                                    <td>
                                        <span class="badge">
                                            <?= e($student['section'] ?: 'Not assigned') ?>
                                        </span>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>

            <?php endif; ?>
        </div>

    <?php endif; ?>

</main>
<!-- =================================================
     REGISTRAR PROFILE MODAL
================================================== -->

<div class="profile-modal" id="profileModal">

    <div class="profile-dialog">

        <div class="modal-header">
            <h2>Registrar Profile Settings</h2>

            <button type="button"
                    class="modal-close"
                    onclick="closeProfileModal()">
                &times;
            </button>
        </div>

        <form method="POST" enctype="multipart/form-data">

            <input type="hidden" name="action"
                   value="update_profile">

            <input type="hidden" name="csrf_token"
                   value="<?= e($csrfToken) ?>">

            <div class="profile-preview">

                <?php if ($profilePictureUrl): ?>

                    <img src="<?= e($profilePictureUrl) ?>"
                         alt="Profile Picture"
                         class="profile-large">

                <?php else: ?>

                    <div class="profile-large profile-initial">
                        <?= e($avatarInitial) ?>
                    </div>

                <?php endif; ?>

            </div>

            <div class="form-group">
                <label>Change Profile Picture</label>

                <input type="file"
                       name="profile_picture"
                       accept=".jpg,.jpeg,.png,.webp,.gif">
            </div>

            <div class="form-group">
                <label>Full Name</label>

                <input type="text"
                       name="full_name"
                       value="<?= e($displayName) ?>"
                       required>
            </div>

            <div class="form-group">
                <label>Email Address</label>

                <input type="email"
                       name="email"
                       value="<?= e($profileUser['email'] ?? '') ?>"
                       required>
            </div>

            <hr>

            <h3>Change Password</h3>

            <p class="help-text">
                Leave the password fields blank if you do not want to change your password.
            </p>

            <div class="form-group">
                <label>Current Password</label>

                <input type="password"
                       name="current_password"
                       autocomplete="current-password">
            </div>

            <div class="form-group">
                <label>New Password</label>

                <input type="password"
                       name="new_password"
                       minlength="6"
                       autocomplete="new-password"
                       placeholder="Minimum 6 characters">
            </div>

            <div class="form-group">
                <label>Confirm New Password</label>

                <input type="password"
                       name="confirm_password"
                       minlength="6"
                       autocomplete="new-password">
            </div>

            <div class="modal-actions">

                <button type="button"
                        class="btn btn-secondary"
                        onclick="closeProfileModal()">
                    Cancel
                </button>

                <button type="submit" class="btn">
                    Save Profile
                </button>

            </div>

        </form>

    </div>

</div>


<!-- =================================================
     JAVASCRIPT
================================================== -->

<script>

function toggleEdit(id) {

    const row = document.getElementById(id);

    if (!row) {
        return;
    }

    if (row.style.display === 'none' || row.style.display === '') {
        row.style.display = 'table-row';
    } else {
        row.style.display = 'none';
    }

}


function openProfileModal() {

    const modal = document.getElementById('profileModal');

    if (modal) {
        modal.style.display = 'flex';
    }

}


function closeProfileModal() {

    const modal = document.getElementById('profileModal');

    if (modal) {
        modal.style.display = 'none';
    }

}


const profileTrigger = document.getElementById('profileTrigger');

if (profileTrigger) {

    profileTrigger.addEventListener('click', function () {
        openProfileModal();
    });

}


const profileModal = document.getElementById('profileModal');

if (profileModal) {

    profileModal.addEventListener('click', function (event) {

        if (event.target === profileModal) {
            closeProfileModal();
        }

    });

}


document.addEventListener('keydown', function (event) {

    if (event.key === 'Escape') {
        closeProfileModal();
    }

});


</script>

</div>

</body>
</html>

