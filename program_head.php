<?php
session_start();
require_once __DIR__ . '/config.php';

if (!isset($_SESSION['user_id'])) { header('Location: index.php'); exit; }
$role = strtolower(trim($_SESSION['role'] ?? ''));
if (!in_array($role, ['program_head', 'program head'], true)) { header('Location: index.php'); exit; }
$programHeadId = (int)$_SESSION['user_id'];

function e($v) { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
function flashMessage($type, $message) { $_SESSION['ph_message'] = ['type'=>$type, 'message'=>$message]; }
function goToPage($page='overview') { header('Location: program_head.php?page='.urlencode($page)); exit; }
function hasColumn(PDO $pdo, string $table, string $column): bool {
    $q = $pdo->prepare("SHOW COLUMNS FROM `$table` LIKE ?"); $q->execute([$column]); return (bool)$q->fetch(PDO::FETCH_ASSOC);
}
function ensureColumn(PDO $pdo, string $table, string $column, string $definition): void {
    if (!hasColumn($pdo, $table, $column)) $pdo->exec("ALTER TABLE `$table` ADD COLUMN `$column` $definition");
}

if (empty($_SESSION['csrf_token'])) $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
$csrfToken = $_SESSION['csrf_token'];

try {
    ensureColumn($pdo, 'users', 'section', 'VARCHAR(100) NULL DEFAULT NULL');
    ensureColumn($pdo, 'users', 'program', 'VARCHAR(150) NULL DEFAULT NULL');
    ensureColumn($pdo, 'users', 'profile_picture', 'VARCHAR(255) NULL DEFAULT NULL');

    $pdo->exec("CREATE TABLE IF NOT EXISTS instructor_section_subjects (
        id INT AUTO_INCREMENT PRIMARY KEY,
        program_head_id INT NOT NULL,
        instructor_id INT NOT NULL,
        section VARCHAR(100) NOT NULL,
        subject_id INT NOT NULL,
        assigned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY unique_instructor_section_subject (instructor_id, section, subject_id),
        INDEX idx_instructor (instructor_id), INDEX idx_section (section), INDEX idx_program_head (program_head_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");

    $pdo->exec("CREATE TABLE IF NOT EXISTS student_archive (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        original_user_id INT NOT NULL,
        student_no VARCHAR(100) NULL,
        full_name VARCHAR(150) NOT NULL,
        email VARCHAR(190) NULL,
        program VARCHAR(150) NULL,
        section VARCHAR(100) NULL,
        user_data LONGTEXT NOT NULL,
        grades_data LONGTEXT NULL,
        archived_by INT NOT NULL,
        archived_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        restored_at DATETIME NULL,
        INDEX idx_archive_student_no (student_no), INDEX idx_archive_date (archived_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
} catch (PDOException $ex) { die('Database setup error: '.e($ex->getMessage())); }

$profileStmt = $pdo->prepare("SELECT id, full_name, password_hash, profile_picture FROM users WHERE id=? LIMIT 1");
$profileStmt->execute([$programHeadId]);
$profileUser = $profileStmt->fetch(PDO::FETCH_ASSOC);
if (!$profileUser) { session_destroy(); header('Location: index.php'); exit; }
$profileMessage = ''; $profileError = '';

if ($_SERVER['REQUEST_METHOD']==='POST' && ($_POST['action'] ?? '')==='update_profile') {
    try {
        if (!hash_equals($_SESSION['csrf_token'] ?? '', $_POST['csrf_token'] ?? '')) throw new RuntimeException('Invalid request. Refresh the page.');
        $name = trim($_POST['full_name'] ?? '');
        if ($name==='' || mb_strlen($name)<2 || mb_strlen($name)>100) throw new RuntimeException('Enter a valid full name (2 to 100 characters).');
        $current = $_POST['current_password'] ?? ''; $new = $_POST['new_password'] ?? ''; $confirm = $_POST['confirm_password'] ?? '';
        $picture = $profileUser['profile_picture'] ?? ''; $uploaded = false;
        if ($new !== '') {
            $stored = (string)($profileUser['password_hash'] ?? '');
            if ($current==='' || !(password_verify($current,$stored) || hash_equals($stored,$current))) throw new RuntimeException('Current password is incorrect.');
            if (strlen($new)<6) throw new RuntimeException('New password must be at least 6 characters.');
            if ($new!==$confirm) throw new RuntimeException('Password confirmation does not match.');
        } elseif ($current!=='' || $confirm!=='') throw new RuntimeException('Complete all password fields or leave them blank.');
        if (isset($_FILES['profile_picture']) && $_FILES['profile_picture']['error']!==UPLOAD_ERR_NO_FILE) {
            if ($_FILES['profile_picture']['error']!==UPLOAD_ERR_OK) throw new RuntimeException('Picture upload failed.');
            if ($_FILES['profile_picture']['size']>5*1024*1024) throw new RuntimeException('Picture must not exceed 5 MB.');
            $tmp=$_FILES['profile_picture']['tmp_name']; $mime=(new finfo(FILEINFO_MIME_TYPE))->file($tmp);
            $types=['image/jpeg'=>'jpg','image/png'=>'png','image/webp'=>'webp','image/gif'=>'gif'];
            if (!isset($types[$mime]) || getimagesize($tmp)===false) throw new RuntimeException('Only JPG, PNG, WEBP, and GIF are allowed.');
            $dir=__DIR__.'/uploads/profile'; if (!is_dir($dir) && !mkdir($dir,0755,true)) throw new RuntimeException('Cannot create profile folder.');
            $fn='program_head_'.$programHeadId.'_'.bin2hex(random_bytes(8)).'.'.$types[$mime];
            if (!move_uploaded_file($tmp,$dir.'/'.$fn)) throw new RuntimeException('Cannot save profile picture.');
            $picture='uploads/profile/'.$fn; $uploaded=true;
        }
        if ($new!=='') { $q=$pdo->prepare('UPDATE users SET full_name=?, profile_picture=?, password_hash=? WHERE id=?'); $q->execute([$name,$picture,password_hash($new,PASSWORD_DEFAULT),$programHeadId]); }
        else { $q=$pdo->prepare('UPDATE users SET full_name=?, profile_picture=? WHERE id=?'); $q->execute([$name,$picture,$programHeadId]); }
        $old=$profileUser['profile_picture'] ?? '';
        if ($uploaded && $old!=='' && strpos($old,'uploads/profile/')===0 && is_file(__DIR__.'/'.$old)) @unlink(__DIR__.'/'.$old);
        $_SESSION['full_name']=$name; $profileMessage='Profile updated successfully.';
        $profileStmt->execute([$programHeadId]); $profileUser=$profileStmt->fetch(PDO::FETCH_ASSOC);
    } catch (Throwable $ex) { $profileError=$ex->getMessage(); }
}
$displayName=$profileUser['full_name'] ?: ($_SESSION['full_name'] ?? 'Program Head');
$profilePicture=$profileUser['profile_picture'] ?? '';
$profilePictureUrl=($profilePicture!=='' && is_file(__DIR__.'/'.$profilePicture)) ? $profilePicture : '';

// Handle dashboard actions.
if ($_SERVER['REQUEST_METHOD']==='POST' && ($_POST['action'] ?? '')!=='update_profile') {
    if (!hash_equals($_SESSION['csrf_token'] ?? '', $_POST['csrf_token'] ?? '')) { flashMessage('error','Invalid request. Please refresh the page.'); goToPage(); }
    $action=$_POST['action'] ?? '';
    try {
        if ($action==='create_account') {
            $accountRole=$_POST['account_role'] ?? '';
            if (!in_array($accountRole,['student','instructor'],true)) throw new RuntimeException('Choose Student or Instructor account.');
            $name=trim($_POST['full_name'] ?? ''); $email=strtolower(trim($_POST['email'] ?? '')); $password=$_POST['password'] ?? '';
            $studentNo=trim($_POST['student_no'] ?? ''); $program=trim($_POST['program'] ?? ''); $section=trim($_POST['section'] ?? '');
            if ($name==='' || mb_strlen($name)<2 || mb_strlen($name)>100) throw new RuntimeException('Enter a valid full name.');
            if (!filter_var($email,FILTER_VALIDATE_EMAIL)) throw new RuntimeException('Enter a valid email address.');
            if (strlen($password)<6) throw new RuntimeException('Password must be at least 6 characters.');
            if ($accountRole==='student' && $studentNo==='') throw new RuntimeException('Student number is required.');
            $q=$pdo->prepare('SELECT id FROM users WHERE LOWER(email)=LOWER(?) LIMIT 1'); $q->execute([$email]);
            if ($q->fetch()) throw new RuntimeException('Email address is already registered.');
            if ($accountRole==='student' && hasColumn($pdo,'users','student_no')) { $q=$pdo->prepare('SELECT id FROM users WHERE student_no=? LIMIT 1'); $q->execute([$studentNo]); if ($q->fetch()) throw new RuntimeException('Student number already exists.'); }
            $cols=['full_name','email','password_hash','role']; $vals=[$name,$email,password_hash($password,PASSWORD_DEFAULT),$accountRole];
            if (hasColumn($pdo,'users','student_no')) { $cols[]='student_no'; $vals[]=$accountRole==='student'?$studentNo:null; }
            if (hasColumn($pdo,'users','program')) { $cols[]='program'; $vals[]=$accountRole==='student'?$program:null; }
            if (hasColumn($pdo,'users','section')) { $cols[]='section'; $vals[]=$accountRole==='student'?$section:null; }
            if (hasColumn($pdo,'users','created_at')) { /* database default is used */ }
            $quoted=array_map(fn($c)=>'`'.$c.'`',$cols); $marks=implode(',',array_fill(0,count($cols),'?'));
            $q=$pdo->prepare('INSERT INTO users ('.implode(',',$quoted).") VALUES ($marks)"); $q->execute($vals);
            flashMessage('success',ucfirst($accountRole).' account created successfully.'); goToPage('accounts');
        }
        if ($action==='archive_student') {
            $studentId=(int)($_POST['student_id'] ?? 0);
            $pdo->beginTransaction();
            $q=$pdo->prepare("SELECT * FROM users WHERE id=? AND LOWER(role)='student' FOR UPDATE"); $q->execute([$studentId]); $student=$q->fetch(PDO::FETCH_ASSOC);
            if (!$student) throw new RuntimeException('Student record not found.');
            $grades=[];
            if ($pdo->query("SHOW TABLES LIKE 'grades'")->fetchColumn()) {
                $gradeColumns=$pdo->query('SHOW COLUMNS FROM grades')->fetchAll(PDO::FETCH_COLUMN);
                $studentKey=in_array('user_id',$gradeColumns,true)?'user_id':(in_array('student_id',$gradeColumns,true)?'student_id':null);
                if ($studentKey) { $q=$pdo->prepare("SELECT * FROM grades WHERE `$studentKey`=?"); $q->execute([$studentId]); $grades=$q->fetchAll(PDO::FETCH_ASSOC); }
            }
            $archive=$pdo->prepare('INSERT INTO student_archive (original_user_id,student_no,full_name,email,program,section,user_data,grades_data,archived_by) VALUES (?,?,?,?,?,?,?,?,?)');
            $archive->execute([$studentId,$student['student_no'] ?? null,$student['full_name'] ?? '',$student['email'] ?? null,$student['program'] ?? null,$student['section'] ?? null,json_encode($student,JSON_UNESCAPED_UNICODE),json_encode($grades,JSON_UNESCAPED_UNICODE),$programHeadId]);
            if (!empty($grades)) { $q=$pdo->prepare("DELETE FROM grades WHERE `$studentKey`=?"); $q->execute([$studentId]); }
            $q=$pdo->prepare('DELETE FROM users WHERE id=? AND LOWER(role)=\'student\''); $q->execute([$studentId]);
            $pdo->commit(); flashMessage('success','Student record and available grade records were moved to Archive.'); goToPage('students');
        }
        if ($action==='restore_student') {
            $archiveId=(int)($_POST['archive_id'] ?? 0);
            $pdo->beginTransaction();
            $q=$pdo->prepare('SELECT * FROM student_archive WHERE id=? AND restored_at IS NULL FOR UPDATE'); $q->execute([$archiveId]); $arch=$q->fetch(PDO::FETCH_ASSOC);
            if (!$arch) throw new RuntimeException('Archived record not found.');
            $data=json_decode($arch['user_data'],true); if (!is_array($data)) throw new RuntimeException('Archived student data is invalid.');
            unset($data['id']);
            $cols=array_keys($data); $allowed=[]; foreach ($cols as $c) if (preg_match('/^[A-Za-z0-9_]+$/',$c) && hasColumn($pdo,'users',$c)) $allowed[$c]=$data[$c];
            if (empty($allowed)) throw new RuntimeException('No compatible student fields were found.');
            $names=array_map(fn($c)=>'`'.$c.'`',array_keys($allowed)); $marks=implode(',',array_fill(0,count($allowed),'?'));
            $q=$pdo->prepare('INSERT INTO users ('.implode(',',$names).") VALUES ($marks)"); $q->execute(array_values($allowed));
            $newId=(int)$pdo->lastInsertId();
            $grades=json_decode($arch['grades_data'] ?? '[]',true);
            if (is_array($grades) && $grades && $pdo->query("SHOW TABLES LIKE 'grades'")->fetchColumn()) {
                $gradeColumns=$pdo->query('SHOW COLUMNS FROM grades')->fetchAll(PDO::FETCH_COLUMN);
                $studentKey=in_array('user_id',$gradeColumns,true)?'user_id':(in_array('student_id',$gradeColumns,true)?'student_id':null);
                if ($studentKey) foreach ($grades as $g) {
                    unset($g['id']); $g[$studentKey]=$newId; $clean=[];
                    foreach ($g as $c=>$v) if (in_array($c,$gradeColumns,true)) $clean[$c]=$v;
                    if ($clean) { $gn=array_map(fn($c)=>'`'.$c.'`',array_keys($clean)); $gm=implode(',',array_fill(0,count($clean),'?')); $ins=$pdo->prepare('INSERT INTO grades ('.implode(',',$gn).") VALUES ($gm)"); $ins->execute(array_values($clean)); }
                }
            }
            $q=$pdo->prepare('UPDATE student_archive SET restored_at=NOW() WHERE id=?'); $q->execute([$archiveId]);
            $pdo->commit(); flashMessage('success','Student account restored. A new user ID was assigned. Please review subject and section assignments.'); goToPage('archive');
        }
        if ($action==='assign_subject') {
            $instructorId=(int)($_POST['instructor_id'] ?? 0); $subjectId=(int)($_POST['subject_id'] ?? 0); $section=trim($_POST['section'] ?? '');
            if (!$instructorId || !$subjectId || $section==='') throw new RuntimeException('Complete all assignment fields.');
            $q=$pdo->prepare("SELECT id FROM users WHERE id=? AND LOWER(role)='instructor'"); $q->execute([$instructorId]); if (!$q->fetch()) throw new RuntimeException('Invalid instructor.');
            $q=$pdo->prepare('SELECT id FROM subjects WHERE id=?'); $q->execute([$subjectId]); if (!$q->fetch()) throw new RuntimeException('Invalid subject.');
            $q=$pdo->prepare('INSERT INTO instructor_section_subjects (program_head_id,instructor_id,section,subject_id) VALUES (?,?,?,?)');
            $q->execute([$programHeadId,$instructorId,$section,$subjectId]); flashMessage('success','Instructor and subject assigned successfully.'); goToPage('assignments');
        }
        if ($action==='remove_assignment') {
            $q=$pdo->prepare('DELETE FROM instructor_section_subjects WHERE id=? AND program_head_id=?'); $q->execute([(int)($_POST['assignment_id'] ?? 0),$programHeadId]);
            flashMessage($q->rowCount()?'success':'error',$q->rowCount()?'Assignment removed.':'Assignment not found.'); goToPage('assignments');
        }
        if ($action==='update_section') {
            $q=$pdo->prepare("UPDATE users SET section=? WHERE id=? AND LOWER(role)='student'"); $q->execute([trim($_POST['section'] ?? ''),(int)($_POST['student_id'] ?? 0)]); flashMessage('success','Student section updated.'); goToPage('students');
        }
    } catch (Throwable $ex) { if ($pdo->inTransaction()) $pdo->rollBack(); flashMessage('error',$ex instanceof PDOException ? 'Unable to complete action: '.$ex->getMessage() : $ex->getMessage()); goToPage($_POST['return_page'] ?? 'overview'); }
}

$totalStudents=(int)$pdo->query("SELECT COUNT(*) FROM users WHERE LOWER(role)='student'")->fetchColumn();
$totalInstructors=(int)$pdo->query("SELECT COUNT(*) FROM users WHERE LOWER(role)='instructor'")->fetchColumn();
$q=$pdo->prepare('SELECT COUNT(*) FROM instructor_section_subjects WHERE program_head_id=?'); $q->execute([$programHeadId]); $totalAssignments=(int)$q->fetchColumn();
$sections=$pdo->query("SELECT DISTINCT TRIM(section) FROM users WHERE LOWER(role)='student' AND section IS NOT NULL AND TRIM(section)<>'' ORDER BY section")->fetchAll(PDO::FETCH_COLUMN);
$search=trim($_GET['search'] ?? ''); $selectedSection=trim($_GET['section'] ?? '');
$sql="SELECT id,student_no,full_name,email,program,section FROM users WHERE LOWER(role)='student'"; $params=[];
if ($search!=='') { $sql.=' AND (full_name LIKE ? OR student_no LIKE ? OR email LIKE ? OR program LIKE ?)'; $t='%'.$search.'%'; array_push($params,$t,$t,$t,$t); }
if ($selectedSection==='__unassigned__') $sql.=" AND (section IS NULL OR TRIM(section)='')"; elseif ($selectedSection!=='') { $sql.=' AND section=?'; $params[]=$selectedSection; }
$sql.=' ORDER BY section,full_name'; $q=$pdo->prepare($sql); $q->execute($params); $students=$q->fetchAll(PDO::FETCH_ASSOC);
$groupedStudents=[]; foreach ($students as $st) { $sec=trim($st['section'] ?? '') ?: 'No Section Assigned'; $groupedStudents[$sec][]=$st; }
$instructors=$pdo->query("SELECT id,full_name,email FROM users WHERE LOWER(role)='instructor' ORDER BY full_name")->fetchAll(PDO::FETCH_ASSOC);
$subjects=$pdo->query('SELECT id,code,title,units,year_level,semester FROM subjects ORDER BY year_level,semester,code')->fetchAll(PDO::FETCH_ASSOC);
$q=$pdo->prepare('SELECT a.id,a.section,a.assigned_at,u.full_name instructor_name,s.code,s.title,s.units,s.year_level,s.semester FROM instructor_section_subjects a JOIN users u ON u.id=a.instructor_id JOIN subjects s ON s.id=a.subject_id WHERE a.program_head_id=? ORDER BY a.section,u.full_name,s.code'); $q->execute([$programHeadId]); $assignments=$q->fetchAll(PDO::FETCH_ASSOC);
$archiveRows=$pdo->query('SELECT * FROM student_archive ORDER BY archived_at DESC')->fetchAll(PDO::FETCH_ASSOC);
$activePage=$_GET['page'] ?? 'overview'; if (!in_array($activePage,['overview','accounts','assignments','students','archive'],true)) $activePage='overview';
$message=$_SESSION['ph_message'] ?? null; unset($_SESSION['ph_message']); $avatarInitial=strtoupper(substr($displayName,0,1));
?>
<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Program Head Dashboard | BCC</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}body{font-family:Arial,Helvetica,sans-serif;background:#4C0808;color:#282828;min-height:100vh}.wrap{max-width:1200px;margin:auto;padding:25px 20px 50px}.header{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:15px;margin-bottom:25px}.brand{display:flex;align-items:center;gap:13px}.logo{width:52px;height:52px;border-radius:50%;background:#fff;color:#4C0808;border:3px solid #E8D5A5;display:flex;align-items:center;justify-content:center;font-weight:bold}.brand h1{color:#fff;font-size:20px}.brand p{color:#E8D5A5;font-size:12px;margin-top:4px}.user-info{display:flex;align-items:center;gap:15px}.profile-trigger{display:flex;align-items:center;gap:10px;border:0;background:transparent;color:#fff;cursor:pointer;text-align:left;padding:5px;border-radius:9px}.profile-avatar{width:45px;height:45px;border-radius:50%;object-fit:cover;border:2px solid #E8D5A5;background:#fff}.profile-initial{display:flex;align-items:center;justify-content:center;color:#4C0808;font-weight:bold}.user-name{display:block;color:#fff;font-size:14px;font-weight:bold;max-width:190px}.role-label{display:block;color:#E8D5A5;font-size:11px;text-transform:uppercase;margin-top:4px}.logout{background:#fff;color:#4C0808;text-decoration:none;padding:10px 17px;border-radius:7px;font-size:13px;font-weight:bold}.navigation{display:flex;flex-wrap:wrap;gap:9px;margin-bottom:25px;border-bottom:1px solid #ffffff38;padding-bottom:15px}.nav-link{color:#fff;text-decoration:none;padding:11px 14px;border-radius:7px;font-size:13px}.nav-link:hover,.nav-link.active{background:#fff;color:#4C0808;font-weight:bold}.welcome,.page-heading{color:#fff;margin-bottom:20px}.welcome h2,.page-heading h2{font-size:24px;margin-bottom:7px}.welcome p,.page-heading p{font-size:13px;color:#E8D5A5;line-height:1.6}.card{background:#fff;border-radius:12px;padding:22px;margin-bottom:18px;box-shadow:0 5px 18px #0002;min-width:0}.card-title{color:#4C0808;font-size:17px;font-weight:bold;margin-bottom:18px}.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:15px}.stat-box{background:#FAF7F3;border:1px solid #EFE5D5;border-left:4px solid #4C0808;padding:18px;border-radius:9px}.stat-box b{display:block;color:#4C0808;font-size:29px;margin-bottom:7px}.stat-box span{color:#777;font-size:12px}.form-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:15px}.form-group{margin-bottom:12px}.form-group label{display:block;color:#444;font-size:12px;font-weight:bold;margin:8px 0 6px}input,select{width:100%;padding:11px;border:1px solid #ddd;border-radius:7px;font-size:13px;background:#fff}input:focus,select:focus{outline:2px solid #4C0808;outline-offset:1px}.btn,.primary-button,.secondary-button{border:0;border-radius:7px;padding:11px 16px;font-weight:bold;cursor:pointer;font-size:13px;display:inline-block;text-decoration:none}.btn,.primary-button{background:#4C0808;color:#fff}.btn-danger{background:#B42318;color:#fff}.btn-small{padding:8px 11px;font-size:12px}.secondary-button{background:#eee;color:#333}.table-scroll{width:100%;overflow-x:auto}table{width:100%;border-collapse:collapse;min-width:720px}th{background:#4C0808;color:#fff;padding:13px 10px;text-align:left;font-size:12px}td{padding:12px 10px;border-bottom:1px solid #eee;font-size:13px;vertical-align:middle}tbody tr:hover{background:#FAF7F3}.badge{display:inline-block;padding:6px 11px;border-radius:50px;font-size:11px;font-weight:bold;background:#F3E6E6;color:#4C0808}.section-heading{color:#4C0808;font-size:18px;margin:22px 0 14px;border-left:4px solid #D4AF37;padding-left:12px;display:flex;justify-content:space-between}.alert{padding:12px 15px;border-radius:7px;margin-bottom:18px;font-size:13px}.alert.success{background:#E3F3EA;color:#1F7A4D}.alert.error{background:#FDE8E6;color:#B42318}.empty{text-align:center;padding:30px;color:#777;background:#FAF7F3;border-radius:8px;font-size:13px}.inline-form{display:flex;align-items:center;gap:7px;min-width:220px}.inline-form input{min-width:110px}.filter-form{display:grid;grid-template-columns:2fr 1fr auto;gap:10px;margin-bottom:18px}.footer{text-align:center;color:#E8D5A5;font-size:11px;margin-top:25px;line-height:1.7}.profile-modal{display:none;position:fixed;inset:0;z-index:999;background:#000a;align-items:center;justify-content:center;padding:18px}.profile-modal.show{display:flex}.profile-dialog{width:100%;max-width:480px;max-height:92vh;overflow-y:auto;background:#fff;border-radius:14px;padding:25px}.profile-dialog h2{color:#4C0808;margin-bottom:6px}.subtext{color:#777;font-size:12px;margin-bottom:20px}.profile-form label{display:block;color:#444;font-weight:bold;font-size:12px;margin:13px 0 6px}.profile-form input{width:100%}.profile-preview{width:90px;height:90px;object-fit:cover;border-radius:50%;border:3px solid #E8D5A5;display:block;margin:0 auto 12px}.profile-actions{display:flex;justify-content:flex-end;gap:9px;margin-top:20px}.muted{font-size:12px;color:#777;line-height:1.5}@media(max-width:700px){.wrap{padding:18px 12px 35px}.brand h1{font-size:16px}.welcome h2,.page-heading h2{font-size:20px}.stats,.form-grid,.filter-form{grid-template-columns:1fr}.card{padding:16px}.user-info{width:100%;justify-content:space-between}.navigation{gap:5px}.nav-link{padding:10px;font-size:12px}}
</style></head><body><div class="wrap">
<header class="header"><div class="brand"><div class="logo">BCC</div><div><h1>Program Head Dashboard</h1><p>Binangonan Catholic College</p></div></div><div class="user-info"><button type="button" class="profile-trigger" id="openProfile"><?php if($profilePictureUrl): ?><img src="<?=e($profilePictureUrl)?>" class="profile-avatar" alt="Profile"><?php else: ?><span class="profile-avatar profile-initial"><?=e($avatarInitial)?></span><?php endif; ?><span><span class="user-name"><?=e($displayName)?></span><span class="role-label">Program Head Account</span></span></button><a href="logout.php" class="logout" onclick="return confirm('Log out?')">Log Out</a></div></header>
<nav class="navigation"><a class="nav-link <?=$activePage==='overview'?'active':''?>" href="program_head.php?page=overview">Overview</a><a class="nav-link <?=$activePage==='accounts'?'active':''?>" href="program_head.php?page=accounts">Create Accounts</a><a class="nav-link <?=$activePage==='assignments'?'active':''?>" href="program_head.php?page=assignments">Instructor Assignments</a><a class="nav-link <?=$activePage==='students'?'active':''?>" href="program_head.php?page=students">Student Records</a><a class="nav-link <?=$activePage==='archive'?'active':''?>" href="program_head.php?page=archive">Student Archive</a></nav>
<?php if($message): ?><div class="alert <?=e($message['type'])?>"><?=e($message['message'])?></div><?php endif; ?><?php if($profileMessage): ?><div class="alert success"><?=e($profileMessage)?></div><?php endif; ?><?php if($profileError): ?><div class="alert error"><?=e($profileError)?></div><?php endif; ?>
<div class="welcome"><h2>Welcome, <?=e($displayName)?>!</h2><p>Manage student and instructor accounts, subject assignments, sections, and archived student records.</p></div>
<?php if($activePage==='overview'): ?>
<div class="card"><div class="card-title">Program Head Overview</div><div class="stats"><div class="stat-box"><b><?=number_format($totalStudents)?></b><span>Registered Students</span></div><div class="stat-box"><b><?=number_format($totalInstructors)?></b><span>Instructors</span></div><div class="stat-box"><b><?=number_format($totalAssignments)?></b><span>Subject Assignments</span></div></div></div>
<div class="card"><div class="card-title">Students Per Section</div><?php if(!$groupedStudents): ?><div class="empty">No student records available.</div><?php else: ?><div class="table-scroll"><table><thead><tr><th>Section</th><th>Number of Students</th></tr></thead><tbody><?php foreach($groupedStudents as $sec=>$list): ?><tr><td><b><?=e($sec)?></b></td><td><?=count($list)?> student(s)</td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?><br><a class="btn" href="program_head.php?page=students">View Student Records</a></div>
<?php elseif($activePage==='accounts'): ?>
<div class="page-heading"><h2>Create Accounts</h2><p>Create student and instructor login accounts.</p></div><div class="card"><div class="card-title">New Account Details</div><form method="post"><input type="hidden" name="csrf_token" value="<?=e($csrfToken)?>"><input type="hidden" name="action" value="create_account"><div class="form-grid"><div class="form-group"><label>Account Type</label><select name="account_role" id="accountRole" required><option value="student">Student</option><option value="instructor">Instructor</option></select></div><div class="form-group"><label>Full Name</label><input name="full_name" maxlength="100" required></div><div class="form-group"><label>Email Address</label><input type="email" name="email" required></div><div class="form-group"><label>Temporary Password (minimum 6 characters)</label><input type="password" name="password" minlength="6" required></div><div class="form-group student-only"><label>Student Number</label><input name="student_no"></div><div class="form-group student-only"><label>Program</label><input name="program" placeholder="Example: BS Information Technology"></div><div class="form-group student-only"><label>Section</label><input name="section" list="sectionOptions" placeholder="Example: BSIT 1-A"><datalist id="sectionOptions"><?php foreach($sections as $sec): ?><option value="<?=e($sec)?>"><?php endforeach; ?></datalist></div></div><p class="muted">Instructor accounts use the <b>instructor</b> role. Student number, program, and section apply only to student accounts.</p><br><button class="btn" type="submit">Create Account</button></form></div>
<div class="card"><div class="card-title">Existing Instructors</div><?php if(!$instructors): ?><div class="empty">No instructor accounts yet.</div><?php else: ?><div class="table-scroll"><table><thead><tr><th>Instructor</th><th>Email</th></tr></thead><tbody><?php foreach($instructors as $i): ?><tr><td><?=e($i['full_name'])?></td><td><?=e($i['email'])?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></div>
<?php elseif($activePage==='assignments'): ?>
<div class="page-heading"><h2>Instructor Assignments</h2><p>Assign instructors to sections and subjects.</p></div><div class="card"><div class="card-title">Assign Instructor, Section, and Subject</div><?php if(!$instructors||!$subjects): ?><div class="empty">Create an instructor account and add subjects before assigning.</div><?php else: ?><form method="post"><input type="hidden" name="csrf_token" value="<?=e($csrfToken)?>"><input type="hidden" name="action" value="assign_subject"><div class="form-grid"><div class="form-group"><label>Instructor</label><select name="instructor_id" required><option value="">Choose Instructor</option><?php foreach($instructors as $i): ?><option value="<?=$i['id']?>"><?=e($i['full_name'])?></option><?php endforeach; ?></select></div><div class="form-group"><label>Section</label><input name="section" list="sectionOptions2" required placeholder="Example: BSIT 1-A"><datalist id="sectionOptions2"><?php foreach($sections as $sec): ?><option value="<?=e($sec)?>"><?php endforeach; ?></datalist></div><div class="form-group"><label>Subject</label><select name="subject_id" required><option value="">Choose Subject</option><?php foreach($subjects as $s): ?><option value="<?=$s['id']?>"><?=e($s['code'].' - '.$s['title'].' (Year '.$s['year_level'].', Semester '.$s['semester'].')')?></option><?php endforeach; ?></select></div></div><button class="btn">Assign Subject</button></form><?php endif; ?></div>
<div class="card"><div class="card-title">Assignment Records</div><?php if(!$assignments): ?><div class="empty">No assignments found.</div><?php else: ?><div class="table-scroll"><table><thead><tr><th>Instructor</th><th>Section</th><th>Subject</th><th>Year</th><th>Semester</th><th>Action</th></tr></thead><tbody><?php foreach($assignments as $a): ?><tr><td><?=e($a['instructor_name'])?></td><td><span class="badge"><?=e($a['section'])?></span></td><td><?=e($a['code'].' - '.$a['title'])?></td><td><?=e($a['year_level'])?></td><td><?=e($a['semester'])?></td><td><form method="post" onsubmit="return confirm('Remove this assignment?')"><input type="hidden" name="csrf_token" value="<?=e($csrfToken)?>"><input type="hidden" name="action" value="remove_assignment"><input type="hidden" name="assignment_id" value="<?=$a['id']?>"><button class="btn btn-danger btn-small">Remove</button></form></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></div>
<?php elseif($activePage==='students'): ?>
<div class="page-heading"><h2>Student Records</h2><p>View, update sections, or archive student accounts.</p></div><div class="card"><div class="card-title">Search and Filter Students</div><form method="get" class="filter-form"><input type="hidden" name="page" value="students"><input name="search" value="<?=e($search)?>" placeholder="Search name, student number, email, or program"><select name="section"><option value="">All Sections</option><option value="__unassigned__" <?=$selectedSection==='__unassigned__'?'selected':''?>>No Section Assigned</option><?php foreach($sections as $sec): ?><option value="<?=e($sec)?>" <?=$selectedSection===$sec?'selected':''?>><?=e($sec)?></option><?php endforeach; ?></select><button class="btn">Filter</button></form><p class="muted">Showing <?=count($students)?> student(s).</p><?php if(!$groupedStudents): ?><div class="empty">No student records found.</div><?php else: foreach($groupedStudents as $sec=>$list): ?><h3 class="section-heading"><?=e($sec)?> <span class="muted"><?=count($list)?> student(s)</span></h3><div class="table-scroll"><table><thead><tr><th>Student Number</th><th>Full Name</th><th>Email</th><th>Program</th><th>Section</th><th>Update Section</th><th>Archive</th></tr></thead><tbody><?php foreach($list as $st): ?><tr><td><?=e($st['student_no'])?></td><td><?=e($st['full_name'])?></td><td><?=e($st['email'])?></td><td><?=e($st['program'])?></td><td><span class="badge"><?=e($st['section'] ?: 'Not assigned')?></span></td><td><form class="inline-form" method="post"><input type="hidden" name="csrf_token" value="<?=e($csrfToken)?>"><input type="hidden" name="action" value="update_section"><input type="hidden" name="student_id" value="<?=$st['id']?>"><input name="section" value="<?=e($st['section'])?>" required><button class="btn btn-small">Save</button></form></td><td><form method="post" onsubmit="return confirm('Move this student and available grades to Archive?')"><input type="hidden" name="csrf_token" value="<?=e($csrfToken)?>"><input type="hidden" name="action" value="archive_student"><input type="hidden" name="student_id" value="<?=$st['id']?>"><button class="btn btn-danger btn-small">Archive</button></form></td></tr><?php endforeach; ?></tbody></table></div><?php endforeach; endif; ?></div>
<?php elseif($activePage==='archive'): ?>
<div class="page-heading"><h2>Student Archive</h2><p>Archived student records are kept here and can be restored.</p></div><div class="card"><div class="card-title">Archived Student Records</div><?php if(!$archiveRows): ?><div class="empty">There are no archived student records.</div><?php else: ?><div class="table-scroll"><table><thead><tr><th>Student Number</th><th>Full Name</th><th>Email</th><th>Program</th><th>Section</th><th>Archived At</th><th>Status</th><th>Action</th></tr></thead><tbody><?php foreach($archiveRows as $ar): ?><tr><td><?=e($ar['student_no'])?></td><td><?=e($ar['full_name'])?></td><td><?=e($ar['email'])?></td><td><?=e($ar['program'])?></td><td><?=e($ar['section'])?></td><td><?=e($ar['archived_at'])?></td><td><?= $ar['restored_at'] ? '<span class="badge">Restored</span>' : '<span class="badge">Archived</span>' ?></td><td><?php if(!$ar['restored_at']): ?><form method="post" onsubmit="return confirm('Restore this student account?')"><input type="hidden" name="csrf_token" value="<?=e($csrfToken)?>"><input type="hidden" name="action" value="restore_student"><input type="hidden" name="archive_id" value="<?=$ar['id']?>"><button class="btn btn-small">Restore</button></form><?php else: ?>—<?php endif; ?></td></tr><?php endforeach; ?></tbody></table></div><?php endif; ?></div>
<?php endif; ?>
<div class="profile-modal" id="profileModal" aria-hidden="true"><div class="profile-dialog" role="dialog" aria-modal="true"><h2>Profile Settings</h2><p class="subtext">Update your profile picture, name, or password.</p><form class="profile-form" method="post" enctype="multipart/form-data"><input type="hidden" name="action" value="update_profile"><input type="hidden" name="csrf_token" value="<?=e($csrfToken)?>"><?php if($profilePictureUrl): ?><img src="<?=e($profilePictureUrl)?>" class="profile-preview" id="profilePreview" alt="Profile preview"><?php else: ?><div class="profile-preview profile-initial" id="profilePreview"><?=e($avatarInitial)?></div><?php endif; ?><label>Profile Picture (JPG, PNG, WEBP, GIF; max 5 MB)</label><input type="file" name="profile_picture" id="profile_picture" accept="image/jpeg,image/png,image/webp,image/gif"><label>Full Name</label><input type="text" name="full_name" value="<?=e($displayName)?>" maxlength="100" required><hr style="border:0;border-top:1px solid #eee;margin:20px 0"><p style="font-size:13px;color:#4C0808;font-weight:bold">Change Password (optional)</p><label>Current Password</label><input type="password" name="current_password"><label>New Password</label><input type="password" name="new_password" minlength="6"><label>Confirm New Password</label><input type="password" name="confirm_password" minlength="6"><div class="profile-actions"><button type="button" class="secondary-button" id="closeProfile">Cancel</button><button class="primary-button">Save Changes</button></div></form></div></div>
<div class="footer">© <?=date('Y')?> Binangonan Catholic College<br>Program Head Dashboard</div></div>
<script>
document.addEventListener('DOMContentLoaded',function(){
 const role=document.getElementById('accountRole');
 function toggleStudentFields(){document.querySelectorAll('.student-only').forEach(el=>{el.style.display=role.value==='student'?'block':'none';const input=el.querySelector('input');if(input)input.required=role.value==='student'&&input.name==='student_no';});}
 if(role){role.addEventListener('change',toggleStudentFields);toggleStudentFields();}
 const modal=document.getElementById('profileModal'),open=document.getElementById('openProfile'),close=document.getElementById('closeProfile'),file=document.getElementById('profile_picture');let preview=document.getElementById('profilePreview');
 function show(){modal.classList.add('show');modal.setAttribute('aria-hidden','false');document.body.style.overflow='hidden';}function hide(){modal.classList.remove('show');modal.setAttribute('aria-hidden','true');document.body.style.overflow='';}
 if(open)open.addEventListener('click',show);if(close)close.addEventListener('click',hide);if(modal)modal.addEventListener('click',ev=>{if(ev.target===modal)hide();});document.addEventListener('keydown',ev=>{if(ev.key==='Escape'&&modal.classList.contains('show'))hide();});
 if(file)file.addEventListener('change',function(){const f=file.files&&file.files[0];if(!f)return;if(!f.type.startsWith('image/')||f.size>5*1024*1024){alert('Choose a valid image up to 5 MB.');file.value='';return;}const reader=new FileReader();reader.onload=ev=>{if(!preview||preview.tagName.toLowerCase()!=='img'){const img=document.createElement('img');img.id='profilePreview';img.className='profile-preview';img.alt='Profile preview';preview.replaceWith(img);preview=img;}preview.src=ev.target.result;};reader.readAsDataURL(f);});
});
</script></body></html>

