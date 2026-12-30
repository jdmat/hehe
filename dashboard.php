<?php
session_start();
require_once 'config.php';


if (!isset($_SESSION['user_id'])) {
    header('Location: index.php');
    exit;
}


if (($_SESSION['role'] ?? '') !== 'student') {

    switch ($_SESSION['role'] ?? '') {
        case 'admin':
            header('Location: admin.php');
            break;
        case 'registrar':
            header('Location: registrar.php');
            break;
        case 'program_head':
            header('Location: program_head.php');
            break;
        case 'professor':
            header('Location: professor.php');
            break;
        default:
            header('Location: index.php');
    }

    exit;
}


function e($s) {
    return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
}



$userId = (int) $_SESSION['user_id'];
$profileMessage = '';
$profileError = '';
$csrfToken = $_SESSION['csrf_token'] ?? bin2hex(random_bytes(32));
$_SESSION['csrf_token'] = $csrfToken;

try {
    
    $columnCheck = $pdo->query("SHOW COLUMNS FROM users LIKE 'profile_picture'");
    $profilePictureColumn = $columnCheck->fetch(PDO::FETCH_ASSOC);

    
    if (!$profilePictureColumn) {
        $pdo->exec('ALTER TABLE users ADD COLUMN profile_picture VARCHAR(255) NULL DEFAULT NULL');
    }

   
    $programColumnCheck = $pdo->query("SHOW COLUMNS FROM users LIKE 'program'");
    $programColumn = $programColumnCheck->fetch(PDO::FETCH_ASSOC);
    if (!$programColumn) {
        $pdo->exec('ALTER TABLE users ADD COLUMN program VARCHAR(150) NULL DEFAULT NULL');
    }

   
    $profileStmt = $pdo->prepare('SELECT id, full_name, password_hash, profile_picture, program FROM users WHERE id = ? LIMIT 1');
    $profileStmt->execute([$userId]);
    $profileUser = $profileStmt->fetch(PDO::FETCH_ASSOC);

    if (!$profileUser) {
        session_destroy();
        header('Location: index.php');
        exit;
    }
} catch (PDOException $ex) {
    
    die('Unable to set up the student profile. Check that config.php connects to the correct database and that the MySQL user has permission to alter the users table. Database error: ' . e($ex->getMessage()) . '<br><br>If needed, run this once in phpMyAdmin: <code>ALTER TABLE users ADD COLUMN profile_picture VARCHAR(255) NULL DEFAULT NULL;</code>');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'update_profile') {
    try {
        if (!hash_equals($_SESSION['csrf_token'] ?? '', $_POST['csrf_token'] ?? '')) {
            throw new RuntimeException('Invalid request. Please refresh the page and try again.');
        }

        $newName = trim($_POST['full_name'] ?? '');
        if ($newName === '' || mb_strlen($newName) < 2 || mb_strlen($newName) > 100) {
            throw new RuntimeException('Please enter a valid name (2 to 100 characters).');
        }

        $newProgram = trim($_POST['program'] ?? '');
        if (mb_strlen($newProgram) > 150) {
            throw new RuntimeException('Program must not exceed 150 characters.');
        }

        $newPassword = $_POST['new_password'] ?? '';
        $confirmPassword = $_POST['confirm_password'] ?? '';
        $currentPassword = $_POST['current_password'] ?? '';
        $newPicturePath = $profileUser['profile_picture'] ?? '';
        $uploadedNewPicture = false;

       
        if ($newPassword !== '') {
            if ($currentPassword === '') {
                throw new RuntimeException('Enter your current password to change it.');
            }
            $storedPassword = (string) $profileUser['password_hash'];
            $passwordIsValid = password_verify($currentPassword, $storedPassword)
                || hash_equals($storedPassword, $currentPassword);  
            if (!$passwordIsValid) {
                throw new RuntimeException('Your current password is incorrect.');
            }
            if ((function_exists('mb_strlen') ? mb_strlen($newPassword, 'UTF-8') : strlen($newPassword)) < 6) {
                throw new RuntimeException('Your new password must be at least 6 characters.');
            }
            if ($newPassword !== $confirmPassword) {
                throw new RuntimeException('New password and confirmation do not match.');
            }
        } elseif ($confirmPassword !== '') {
            throw new RuntimeException('Enter a new password first, or leave both password fields blank.');
        }

        
        if (isset($_FILES['profile_picture']) && $_FILES['profile_picture']['error'] !== UPLOAD_ERR_NO_FILE) {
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
            if (!isset($allowedTypes[$mime]) || getimagesize($tmpFile) === false) {
                throw new RuntimeException('Only JPG, PNG, WEBP, and GIF images are allowed.');
            }

            $uploadDirectory = __DIR__ . '/uploads/profile';
            if (!is_dir($uploadDirectory) && !mkdir($uploadDirectory, 0755, true)) {
                throw new RuntimeException('Unable to create the profile upload folder.');
            }

            $fileName = 'student_' . $userId . '_' . bin2hex(random_bytes(8)) . '.' . $allowedTypes[$mime];
            if (!move_uploaded_file($tmpFile, $uploadDirectory . '/' . $fileName)) {
                throw new RuntimeException('Unable to save the uploaded picture.');
            }
            $newPicturePath = 'uploads/profile/' . $fileName;
            $uploadedNewPicture = true;
        }

        if ($newPassword !== '') {
            $update = $pdo->prepare('UPDATE users SET full_name = ?, program = ?, profile_picture = ?, password_hash = ? WHERE id = ?');
            $update->execute([$newName, $newProgram, $newPicturePath, password_hash($newPassword, PASSWORD_DEFAULT), $userId]);
        } else {
            $update = $pdo->prepare('UPDATE users SET full_name = ?, program = ?, profile_picture = ? WHERE id = ?');
            $update->execute([$newName, $newProgram, $newPicturePath, $userId]);
        }

        
        $oldPicture = $profileUser['profile_picture'] ?? '';
        if ($uploadedNewPicture && $oldPicture !== '' && strpos($oldPicture, 'uploads/profile/') === 0) {
            $oldPath = __DIR__ . '/' . $oldPicture;
            if (is_file($oldPath)) {
                @unlink($oldPath);
            }
        }

        $_SESSION['full_name'] = $newName;
        $profileMessage = 'Your profile has been updated successfully.';
        $profileStmt = $pdo->prepare('SELECT id, full_name, password_hash, profile_picture, program FROM users WHERE id = ? LIMIT 1');
        $profileStmt->execute([$userId]);
        $profileUser = $profileStmt->fetch(PDO::FETCH_ASSOC);
    } catch (Throwable $ex) {
        $profileError = $ex->getMessage();
    }
}

$displayName = $profileUser['full_name'] ?: ($_SESSION['full_name'] ?? 'Student');
$displayProgram = trim((string)($profileUser['program'] ?? ''));
$profilePicture = $profileUser['profile_picture'] ?? '';
$profilePictureUrl = ($profilePicture !== '' && is_file(__DIR__ . '/' . $profilePicture))
    ? $profilePicture
    : '';


$stmt = $pdo->prepare(
    'SELECT
        s.id,
        s.code,
        s.title,
        s.units,
        s.prerequisite,
        s.year_level,
        s.semester,
        g.grade,
        g.is_ongoing,
        g.remark
    FROM subjects s
    LEFT JOIN grades g
        ON g.subject_id = s.id
        AND g.user_id = ?
    ORDER BY s.year_level, s.semester, s.id'
);

$stmt->execute([$_SESSION['user_id']]);
$rows = $stmt->fetchAll(PDO::FETCH_ASSOC);


$totalUnits = 0;
$doneUnits = 0;
$passed = 0;
$gradedUnits = 0;
$weighted = 0;

$bySem = [];
$passedCodes = [];

foreach ($rows as $r) {

    $units = (int)$r['units'];
    $totalUnits += $units;

    $key = $r['year_level'] . '-' . $r['semester'];
    $bySem[$key][] = $r;

    if (
        $r['grade'] !== null &&
        !$r['is_ongoing'] &&
        empty($r['remark'])
    ) {

        $grade = (float)$r['grade'];

        $gradedUnits += $units;
        $weighted += $units * $grade;

        if ($grade <= 3.0) {
            $doneUnits += $units;
            $passed++;
            $passedCodes[] = $r['code'];
        }
    }
}


$gwa = $gradedUnits > 0
    ? number_format($weighted / $gradedUnits, 2)
    : '-';


$pct = $totalUnits > 0
    ? round(($doneUnits / $totalUnits) * 100)
    : 0;

$remaining = count($rows) - $passed;

$ord = [
    1 => '1st',
    2 => '2nd',
    3 => '3rd',
    4 => '4th'
];


function missingPrereqs($r, $passedCodes) {

    $p = trim($r['prerequisite'] ?? '');

    if (
        $p === '' ||
        strcasecmp($p, 'None') === 0 ||
        stripos($p, 'Standing') !== false
    ) {
        return [];
    }

    $missing = [];

    foreach (explode('/', $p) as $code) {

        $code = trim($code);

        if (!in_array($code, $passedCodes, true)) {
            $missing[] = $code;
        }
    }

    return $missing;
}


function status($r) {

    if ($r['is_ongoing']) {
        return ['Ongoing', 'ongoing'];
    }

    if (!empty($r['remark'])) {

        $names = [
            'INC' => ['Incomplete', 'ongoing'],
            'AW'  => ['Authorized Withdrawal', 'neutral'],
            'UW'  => ['Unauthorized Withdrawal', 'failed']
        ];

        return $names[$r['remark']]
            ?? [$r['remark'], 'neutral'];
    }

    if ($r['grade'] === null) {
        return ['Not Yet Taken', 'neutral'];
    }

    $grade = (float)$r['grade'];

    if ($grade <= 3.0) {
        return ['Passed', 'passed'];
    }

    if ($grade == 4.0) {
        return ['Conditional', 'ongoing'];
    }

    return ['Failed', 'failed'];
}
?>

<!DOCTYPE html>
<html lang="en">

<head>

<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">

<title>Student Dashboard | BCC</title>

<style>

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

.user-name {
    color: #ffffff;
    font-size: 14px;
    font-weight: bold;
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

    transition: 0.2s;
}

.logout:hover {
    background: #E8D5A5;
}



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
}



.card {
    background: #ffffff;
    border-radius: 12px;
    padding: 22px;
    margin-bottom: 18px;

    box-shadow: 0 5px 18px rgba(0,0,0,0.12);
}

.card-title {
    color: #4C0808;
    font-size: 17px;
    font-weight: bold;
    margin-bottom: 18px;
}



.stats {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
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



.progress-info {
    display: flex;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;

    font-size: 13px;
    color: #666666;
    margin-top: 22px;
    margin-bottom: 9px;
}

.progress-bar {
    height: 12px;
    width: 100%;

    background: #EDE7E0;
    border-radius: 50px;
    overflow: hidden;
}

.progress-fill {
    height: 100%;
    background: #4C0808;
    border-radius: 50px;
    transition: width 0.4s ease;
}



.semester-title {
    color: #4C0808;
    font-size: 18px;
    margin-bottom: 17px;

    border-left: 4px solid #D4AF37;
    padding-left: 12px;
}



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



.badge {
    display: inline-block;
    padding: 6px 11px;

    border-radius: 50px;

    font-size: 11px;
    font-weight: bold;
    white-space: nowrap;
}

.passed {
    background: #E3F3EA;
    color: #1F7A4D;
}

.failed {
    background: #FDE8E6;
    color: #B42318;
}

.ongoing {
    background: #FFF1D6;
    color: #8A5A00;
}

.neutral {
    background: #EEEEEE;
    color: #666666;
}


.warn {
    color: #B42318;
    font-size: 11px;
    margin-top: 7px;
    font-weight: 600;
}


.empty {
    text-align: center;
    padding: 35px;
    color: #777777;
}



.footer {
    text-align: center;
    color: #E8D5A5;
    font-size: 11px;
    margin-top: 25px;
    line-height: 1.7;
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

    .welcome h2 {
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

}


.profile-trigger {
    display: flex; align-items: center; gap: 10px; border: 0; background: transparent;
    color: #fff; cursor: pointer; text-align: left; padding: 5px; border-radius: 9px;
}
.profile-trigger:hover { background: rgba(255,255,255,.10); }
.profile-avatar {
    width: 45px; height: 45px; border-radius: 50%; object-fit: cover;
    border: 2px solid #E8D5A5; background: #fff;
}
.profile-initial { display:flex; align-items:center; justify-content:center; color:#4C0808; font-weight:bold; }
.profile-trigger .user-name { max-width: 190px; overflow-wrap:anywhere; }
.header-actions { display:flex; align-items:center; gap:12px; }
.print-button, .primary-button, .secondary-button {
    border:0; border-radius:7px; padding:11px 16px; font-weight:bold; cursor:pointer; font-size:13px;
}
.print-button, .primary-button { background:#4C0808; color:#fff; }
.print-button:hover, .primary-button:hover { background:#6b1111; }
.secondary-button { background:#eee; color:#333; }
.profile-modal {
    display:none; position:fixed; inset:0; z-index:999; background:rgba(0,0,0,.65);
    align-items:center; justify-content:center; padding:18px;
}
.profile-modal.show { display:flex; }
.profile-dialog {
    width:100%; max-width:480px; max-height:92vh; overflow-y:auto; background:#fff;
    border-radius:14px; padding:25px; box-shadow:0 15px 45px rgba(0,0,0,.25);
}
.profile-dialog h2 { color:#4C0808; margin-bottom:6px; font-size:21px; }
.profile-dialog .subtext { color:#777; font-size:12px; margin-bottom:20px; }
.profile-form label { display:block; color:#444; font-weight:bold; font-size:12px; margin:13px 0 6px; }
.profile-form input[type=text], .profile-form input[type=password], .profile-form input[type=file] {
    width:100%; padding:11px; border:1px solid #ddd; border-radius:7px; font-size:13px; background:#fff;
}
.profile-preview { width:90px; height:90px; object-fit:cover; border-radius:50%; border:3px solid #E8D5A5; display:block; margin:0 auto 12px; background:#f5f5f5; }
.profile-actions { display:flex; justify-content:flex-end; gap:9px; margin-top:20px; }
.form-message { padding:11px 13px; border-radius:7px; margin-bottom:15px; font-size:13px; }
.form-success { background:#e7f6ec; color:#176b39; }
.form-error { background:#fdebea; color:#a3211b; }
.print-heading { display:none; }
@media(max-width:700px) {
    .header-actions { width:100%; justify-content:space-between; }
    .profile-trigger .user-name { max-width:150px; }
    .profile-dialog { padding:20px; }
}

@media print {
    @page { size: A4 portrait; margin: 14mm; }
    body { background:#fff !important; color:#000; }
    .wrap { max-width:none; padding:0; }
    .header, .welcome, .no-print, .footer, .profile-modal { display:none !important; }
    .card { box-shadow:none; border:1px solid #bbb; break-inside:avoid; padding:14px; margin-bottom:12px; }
    .print-heading { display:block; text-align:center; margin-bottom:18px; }
    .print-heading h1 { color:#4C0808; font-size:19px; margin-bottom:4px; }
    .print-heading p { font-size:11px; }
    .table-scroll { overflow:visible; }
    table { min-width:0; width:100%; }
    th, td { padding:7px 5px; font-size:9px; color:#000; }
    th { background:#eee !important; color:#000 !important; -webkit-print-color-adjust:exact; print-color-adjust:exact; }
    .badge { border:1px solid #999; background:#fff !important; color:#000 !important; }
    .semester-title { font-size:13px; }
    .warn { color:#000; }
}

</style>

</head>

<body>

<div class="wrap">

    <!-- HEADER -->

    <header class="header">

        <div class="brand">

            <div class="logo">
                BCC
            </div>

            <div>

                <h1>Subject Checklist</h1>

                <p>
                    Binangonan Catholic College
                </p>

            </div>

        </div>

        <div class="user-info">
            <button type="button" class="profile-trigger" id="openProfile" title="Edit your profile">
                <?php if ($profilePictureUrl): ?>
                    <img src="<?= e($profilePictureUrl) ?>" class="profile-avatar" alt="Profile picture">
                <?php else: ?>
                    <span class="profile-avatar profile-initial"><?= e(strtoupper(substr($displayName, 0, 1))) ?></span>
                <?php endif; ?>
                <span>
                    <span class="user-name"><?= e($displayName) ?></span>
                    <span class="role-label" style="display:block;">Student Account · Edit Profile</span>
                </span>
            </button>
            <a href="logout.php" class="logout">Log Out</a>
        </div>

    </header>

    <!-- WELCOME -->

    <div class="welcome">

        <h2>
            Welcome, <?= e($displayName) ?>!
        </h2>

        <p>
            Monitor your academic progress and subject grades.
        </p>

    </div>

    <div class="print-heading">
        <h1>BINANGONAN CATHOLIC COLLEGE</h1>
        <p>STUDENT SUBJECT CHECKLIST AND GRADES</p>
        <p><strong>Full Name:</strong> <?= e($displayName) ?></p>
        <p><strong>Program:</strong> <?= e($displayProgram !== '' ? $displayProgram : 'Not specified') ?></p>
    </div>

    <div class="no-print" style="display:flex;justify-content:flex-end;margin-bottom:15px;">
        <button type="button" class="print-button" onclick="window.print()">&#128424; Print Grades</button>
    </div>

    <!-- OVERALL STATISTICS -->

    <div class="card">

        <div class="card-title">
            Academic Overview
        </div>

        <div class="stats">

            <div class="stat-box">

                <b><?= e($gwa) ?></b>

                <span>
                    Overall GWA
                </span>

            </div>

            <div class="stat-box">

                <b><?= $passed ?></b>

                <span>
                    Subjects Passed
                </span>

            </div>

            <div class="stat-box">

                <b><?= $remaining ?></b>

                <span>
                    Subjects Remaining
                </span>

            </div>

        </div>

        <!-- PROGRESS -->

        <div class="progress-info">

            <span>
                Academic Completion
            </span>

            <strong>
                <?= $pct ?>%
            </strong>

        </div>

        <div
            class="progress-bar"
            role="progressbar"
            aria-valuenow="<?= $pct ?>"
            aria-valuemin="0"
            aria-valuemax="100"
        >

            <div
                class="progress-fill"
                style="width: <?= $pct ?>%"
            ></div>

        </div>

        <div class="progress-info">

            <span>
                <?= $doneUnits ?> of <?= $totalUnits ?> units completed
            </span>

            <span>
                <?= $totalUnits - $doneUnits ?> units remaining
            </span>

        </div>

    </div>

    <!-- SUBJECT CHECKLIST -->

    <?php if (empty($bySem)): ?>

        <div class="card empty">

            No subjects found in the database.

        </div>

    <?php else: ?>

        <?php foreach ($bySem as $key => $subjects):

            [$y, $s] = explode('-', (string)$key);

            $yearLabel = $ord[(int)$y] ?? $y;
            $semesterLabel = $ord[(int)$s] ?? $s;

        ?>

        <div class="card">

            <h2 class="semester-title">

                <?= e($yearLabel) ?> Year
                - <?= e($semesterLabel) ?> Semester

            </h2>

            <div class="table-scroll">

                <table>

                    <thead>

                        <tr>
                            <th>Subject Code</th>
                            <th>Subject Description</th>
                            <th>Units</th>
                            <th>Prerequisite</th>
                            <th>Grade</th>
                            <th>Status</th>
                        </tr>

                    </thead>

                    <tbody>

                    <?php foreach ($subjects as $r):

                        [$label, $cls] = status($r);

                    ?>

                        <tr>

                            <td>
                                <strong><?= e($r['code']) ?></strong>
                            </td>

                            <td>
                                <?= e($r['title']) ?>
                            </td>

                            <td>
                                <?= e($r['units']) ?>
                            </td>

                            <td>
                                <?= e($r['prerequisite']) ?>
                            </td>

                            <td>

                                <?php

                                if (!empty($r['remark'])) {

                                    echo e($r['remark']);

                                } elseif (
                                    $r['grade'] !== null &&
                                    !$r['is_ongoing']
                                ) {

                                    echo e(
                                        number_format(
                                            (float)$r['grade'],
                                            2
                                        )
                                    );

                                } else {

                                    echo '-';

                                }

                                ?>

                            </td>

                            <td>

                                <span class="badge <?= e($cls) ?>">
                                    <?= e($label) ?>
                                </span>

                                <?php

                                if (
                                    $r['grade'] === null &&
                                    !$r['is_ongoing'] &&
                                    empty($r['remark'])
                                ) {

                                    $miss = missingPrereqs(
                                        $r,
                                        $passedCodes
                                    );

                                    if ($miss):

                                ?>

                                    <div class="warn">

                                        Needs:
                                        <?= e(implode(', ', $miss)) ?>

                                    </div>

                                <?php
                                    endif;
                                }
                                ?>

                            </td>

                        </tr>

                    <?php endforeach; ?>

                    </tbody>

                </table>

            </div>

        </div>

        <?php endforeach; ?>

    <?php endif; ?>

    <!-- PROFILE SETTINGS MODAL -->
    <div class="profile-modal" id="profileModal" aria-hidden="true">
        <div class="profile-dialog" role="dialog" aria-modal="true" aria-labelledby="profileTitle">
            <h2 id="profileTitle">Profile Settings</h2>
            <p class="subtext">Update your profile picture, name, or password.</p>

            <?php if ($profileMessage): ?>
                <div class="form-message form-success"><?= e($profileMessage) ?></div>
            <?php endif; ?>
            <?php if ($profileError): ?>
                <div class="form-message form-error"><?= e($profileError) ?></div>
            <?php endif; ?>

            <form class="profile-form" method="POST" enctype="multipart/form-data">
                <input type="hidden" name="action" value="update_profile">
                <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">

                <?php if ($profilePictureUrl): ?>
                    <img src="<?= e($profilePictureUrl) ?>" class="profile-preview" id="profilePreview" alt="Profile preview">
                <?php else: ?>
                    <div class="profile-preview profile-initial" id="profilePreview" style="font-size:30px;"><?= e(strtoupper(substr($displayName, 0, 1))) ?></div>
                <?php endif; ?>

                <label for="profile_picture">Profile Picture (JPG, PNG, WEBP, GIF; max 5 MB)</label>
                <input type="file" name="profile_picture" id="profile_picture" accept="image/jpeg,image/png,image/webp,image/gif">

                <label for="full_name">Full Name</label>
                <input type="text" name="full_name" id="full_name" value="<?= e($displayName) ?>" maxlength="100" required>

                <label for="program">Program</label>
                <input type="text" name="program" id="program" value="<?= e($displayProgram) ?>" maxlength="150" placeholder="Enter your program (e.g. BS Information Technology)">

                <hr style="border:0;border-top:1px solid #eee;margin:20px 0;">
                <p style="font-size:13px;color:#4C0808;font-weight:bold;">Change Password (optional)</p>

                <label for="current_password">Current Password</label>
                <input type="password" name="current_password" id="current_password" autocomplete="current-password">

                <label for="new_password">New Password</label>
                <input type="password" name="new_password" id="new_password" minlength="6" autocomplete="new-password" placeholder="At least 6 characters">

                <label for="confirm_password">Confirm New Password</label>
                <input type="password" name="confirm_password" id="confirm_password" minlength="6" autocomplete="new-password">

                <div class="profile-actions">
                    <button type="button" class="secondary-button" id="closeProfile">Cancel</button>
                    <button type="submit" class="primary-button">Save Changes</button>
                </div>
            </form>
        </div>
    </div>

    <!-- FOOTER -->

    <div class="footer">

        © <?= date('Y') ?> Binangonan Catholic College

        <br>

        Subject Checklist and Grade Monitor

    </div>

</div>


<script>
document.addEventListener('DOMContentLoaded', function () {
    const openButton = document.getElementById('openProfile');
    const closeButton = document.getElementById('closeProfile');
    const modal = document.getElementById('profileModal');
    const pictureInput = document.getElementById('profile_picture');
    let preview = document.getElementById('profilePreview');

    if (!openButton || !modal) {
        console.error('Profile button or profile modal was not found.');
        return;
    }

    function openProfile() {
        modal.classList.add('show');
        modal.setAttribute('aria-hidden', 'false');
        document.body.style.overflow = 'hidden';
        const nameInput = document.getElementById('full_name');
        if (nameInput) nameInput.focus();
    }

    function closeProfile() {
        modal.classList.remove('show');
        modal.setAttribute('aria-hidden', 'true');
        document.body.style.overflow = '';
    }

    openButton.addEventListener('click', openProfile);
    if (closeButton) closeButton.addEventListener('click', closeProfile);
    modal.addEventListener('click', function (event) {
        if (event.target === modal) closeProfile();
    });
    document.addEventListener('keydown', function (event) {
        if (event.key === 'Escape' && modal.classList.contains('show')) closeProfile();
    });

    if (pictureInput) {
        pictureInput.addEventListener('change', function () {
            const file = pictureInput.files && pictureInput.files[0];
            if (!file) return;
            if (!file.type.startsWith('image/')) {
                alert('Please select an image file.');
                pictureInput.value = '';
                return;
            }
            const reader = new FileReader();
            reader.onload = function (event) {
                if (!preview || preview.tagName.toLowerCase() !== 'img') {
                    const image = document.createElement('img');
                    image.id = 'profilePreview';
                    image.className = 'profile-preview';
                    image.alt = 'Profile preview';
                    if (preview) preview.replaceWith(image);
                    preview = image;
                }
                preview.src = event.target.result;
            };
            reader.readAsDataURL(file);
        });
    }

    
    if (modal.querySelector('.form-message')) openProfile();
});
</script>

</body>

</html>
