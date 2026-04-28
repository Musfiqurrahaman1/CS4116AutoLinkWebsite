<?php
header("Access-Control-Allow-Origin: *");
header("Access-Control-Allow-Methods: GET, POST, OPTIONS");
header("Access-Control-Allow-Headers: Content-Type");
header("Content-Type: application/json");
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { http_response_code(200); exit(); }

$host = 'localhost';
$user = 'root';
$pass = '';
$db   = 'rblaq_autolink_db';
if (strpos($_SERVER['HTTP_HOST'] ?? '', 'helioho') !== false) {
    $user = 'musfiqurrahaman1_admin';
    $pass = 'Ruqifsum12@';
    $db   = 'musfiqurrahaman1_autolink';
}

$conn = new mysqli($host, $user, $pass, $db);
if ($conn->connect_error) { echo json_encode(['error' => 'DB: ' . $conn->connect_error]); exit(); }
$conn->set_charset('utf8mb4');

// Detect actual columns in users table
$userCols = [];
$cr = $conn->query("SHOW COLUMNS FROM users");
while($row = $cr->fetch_assoc()) $userCols[] = $row['Field'];
$hasBanned  = in_array('banned', $userCols);
$hasDob     = in_array('dob', $userCols);
$hasGender  = in_array('gender', $userCols);
$hasFavBrand= in_array('fav_brand', $userCols);
$hasFavEvent= in_array('fav_event', $userCols);

// Detect links column names
$link1 = 'user_1'; $link2 = 'user_2';
$lc = $conn->query("SHOW COLUMNS FROM links LIKE 'user1_id'");
if ($lc && $lc->num_rows > 0) { $link1 = 'user1_id'; $link2 = 'user2_id'; }

$action = $_GET['action'] ?? '';
$body   = json_decode(file_get_contents('php://input'), true) ?? [];

function getProfile($conn, $uid) {
    $r = $conn->query("SELECT * FROM profiles WHERE user_id=".intval($uid)." LIMIT 1");
    if ($r && $r->num_rows > 0) return $r->fetch_assoc();
    return [];
}

function isBanned($conn, $uid) {
    $r = $conn->query("SELECT user_id FROM banned WHERE user_id=".intval($uid)." LIMIT 1");
    return ($r && $r->num_rows > 0);
}

switch ($action) {

    case 'signup':
        // Strip any SQL injection attempts from name fields
        $fn = preg_replace("/['\"\;\-\=\(\)\/\*]/", '', $conn->real_escape_string($body['first_name'] ?? ''));
        $ln = preg_replace("/['\"\;\-\=\(\)\/\*]/", '', $conn->real_escape_string($body['last_name']  ?? ''));
        $em = strtolower(trim($conn->real_escape_string($body['email'] ?? '')));
        $pw = password_hash($body['password'] ?? '', PASSWORD_DEFAULT);
        $dob= $conn->real_escape_string($body['dob']        ?? '');
        $gen= $conn->real_escape_string($body['gender']     ?? '');
        $br = $conn->real_escape_string($body['fav_brand']  ?? '');
        $ev = $conn->real_escape_string($body['fav_event']  ?? '');
        $sq = $conn->real_escape_string($body['security_question'] ?? '');
        $sa = $conn->real_escape_string(strtolower(trim($body['security_answer'] ?? '')));
        if (!$fn||!$em||!$body['password']) { echo json_encode(['error'=>'Missing fields']); break; }
        $plain = $body['password'];
        if (strlen($plain)<8||!preg_match('/[A-Z]/',$plain)||!preg_match('/[a-z]/',$plain)||!preg_match('/[^a-zA-Z0-9]/',$plain)) {
            echo json_encode(['error'=>'Password needs 8+ chars, upper, lower, symbol']); break;
        }
        $chk = $conn->query("SELECT user_id FROM users WHERE email='$em' LIMIT 1");
        if ($chk->num_rows > 0) { echo json_encode(['error'=>'Email already registered']); break; }
        // Build insert dynamically based on available columns
        $userCols2 = [];
        $cr2 = $conn->query("SHOW COLUMNS FROM users");
        while($row2 = $cr2->fetch_assoc()) $userCols2[] = $row2['Field'];
        
        $cols = "first_name,last_name,email,password_hash,security_question,security_answer,user_type";
        $vals = "'$fn','$ln','$em','$pw','$sq','$sa','user'";
        if (in_array('dob',$userCols2))          { $cols .= ",dob";          $vals .= ",'$dob'"; }
        if (in_array('gender',$userCols2))       { $cols .= ",gender";       $vals .= ",'$gen'"; }
        if (in_array('created_at',$userCols2))   { $cols .= ",created_at";   $vals .= ",NOW()"; }
        $result = $conn->query("INSERT INTO users ($cols) VALUES ($vals)");
        if (!$result) { echo json_encode(['error' => 'Signup failed: ' . $conn->error]); break; }
        $uid = $conn->insert_id;
        $conn->query("INSERT IGNORE INTO profiles (user_id,dob,gender,fav_brand,fav_event,location,last_updated) VALUES ($uid,'$dob','$gen','$br','$ev','',NOW())");
        echo json_encode(['user_id'=>$uid,'first_name'=>$fn,'user_type'=>'user']);
        break;

    case 'google_login':
        $credential = $body['credential'] ?? '';
        if (!$credential) { echo json_encode(['error'=>'No credential']); break; }
        
        // Decode the JWT token (Google ID token) without verification for now
        $parts = explode('.', $credential);
        if (count($parts) !== 3) { echo json_encode(['error'=>'Invalid token']); break; }
        $payload = json_decode(base64_decode(str_pad(strtr($parts[1], '-_', '+/'), strlen($parts[1]) % 4, '=', STR_PAD_RIGHT)), true);
        
        if (!$payload || empty($payload['email'])) { echo json_encode(['error'=>'Could not read Google account']); break; }
        
        $gEmail = strtolower(trim($conn->real_escape_string($payload['email'])));
        $gFirst = $conn->real_escape_string($payload['given_name']  ?? 'Google');
        $gLast  = $conn->real_escape_string($payload['family_name'] ?? 'User');
        
        // Check if user exists
        $r = $conn->query("SELECT * FROM users WHERE email='$gEmail' LIMIT 1");
        if ($r && $r->num_rows > 0) {
            // Existing user - log them in
            $u = $r->fetch_assoc();
        } else {
            // New user - auto register
            $fakePw = password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT);
            $conn->query("INSERT INTO users (first_name, last_name, email, password_hash, user_type, join_date) VALUES ('$gFirst','$gLast','$gEmail','$fakePw','user',NOW())");
            $newId = $conn->insert_id;
            $conn->query("INSERT IGNORE INTO profiles (user_id, last_updated) VALUES ($newId, NOW())");
            $r2 = $conn->query("SELECT * FROM users WHERE user_id=$newId LIMIT 1");
            $u = $r2->fetch_assoc();
        }
        
        if (isBanned($conn, $u['user_id'])) { echo json_encode(['error'=>'Account banned']); break; }
        $p = getProfile($conn, $u['user_id']);
        $u['location']    = $p['location']    ?? '';
        $u['fav_brand']   = $p['fav_brand']   ?? '';
        $u['fav_event']   = $p['fav_event']   ?? '';
        $u['description'] = $p['description'] ?? '';
        $u['gender']      = $p['gender']      ?? '';
        unset($u['password_hash'], $u['security_answer']);
        echo json_encode($u);
        break;

    case 'login':
        $em = strtolower(trim($conn->real_escape_string($body['email'] ?? '')));
        $pw = $body['password'] ?? '';
        $r  = $conn->query("SELECT * FROM users WHERE email='$em' LIMIT 1");
        if (!$r||$r->num_rows===0) { echo json_encode(['error'=>'Email not found']); break; }
        $u  = $r->fetch_assoc();
        if (!password_verify($pw, $u['password_hash'])) { echo json_encode(['error'=>'Incorrect password']); break; }
        if (isBanned($conn, $u['user_id'])) { echo json_encode(['error'=>'Account banned']); break; }
        $p  = getProfile($conn, $u['user_id']);
        $u['location']    = $p['location']    ?? '';
        $u['fav_brand']   = $p['fav_brand']   ?? '';
        $u['fav_event']   = $p['fav_event']   ?? '';
        $u['description'] = $p['description'] ?? '';
        $u['dob']         = $p['dob']         ?? ($u['dob'] ?? '');
        $u['gender']      = $p['gender']      ?? ($u['gender'] ?? '');
        unset($u['password_hash'],$u['security_answer']);
        echo json_encode($u);
        break;

    case 'get_security_question':
        $em = $conn->real_escape_string($_GET['email'] ?? '');
        $r  = $conn->query("SELECT user_id,security_question FROM users WHERE email='$em' LIMIT 1");
        if (!$r||$r->num_rows===0) { echo json_encode(['error'=>'Email not found']); break; }
        echo json_encode($r->fetch_assoc());
        break;

    case 'verify_security':
        $uid = intval($body['user_id'] ?? 0);
        $ans = $conn->real_escape_string(strtolower(trim($body['security_answer'] ?? '')));
        $r   = $conn->query("SELECT security_answer FROM users WHERE user_id=$uid LIMIT 1");
        if (!$r||$r->num_rows===0) { echo json_encode(['error'=>'User not found']); break; }
        $u   = $r->fetch_assoc();
        if ($u['security_answer'] !== $ans) { echo json_encode(['error'=>'Wrong answer']); break; }
        echo json_encode(['success'=>true]);
        break;

    case 'reset_password':
        $uid = intval($body['user_id'] ?? 0);
        $np  = password_hash($body['new_password'] ?? '', PASSWORD_DEFAULT);
        $conn->query("UPDATE users SET password_hash='$np' WHERE user_id=$uid");
        echo json_encode(['success'=>true]);
        break;

    case 'update_profile':
        $uid  = intval($body['user_id'] ?? 0);
        $dob  = $conn->real_escape_string($body['dob']         ?? '');
        $gen  = $conn->real_escape_string($body['gender']      ?? '');
        $loc  = $conn->real_escape_string($body['location']    ?? '');
        $br   = $conn->real_escape_string($body['fav_brand']   ?? '');
        $ev   = $conn->real_escape_string($body['fav_event']   ?? '');
        $desc = $conn->real_escape_string($body['description'] ?? '');
        $conn->query("INSERT INTO profiles (user_id,dob,gender,location,fav_brand,fav_event,description,last_updated)
            VALUES ($uid,'$dob','$gen','$loc','$br','$ev','$desc',NOW())
            ON DUPLICATE KEY UPDATE dob='$dob',gender='$gen',location='$loc',fav_brand='$br',fav_event='$ev',description='$desc',last_updated=NOW()");
        echo json_encode(['success'=>true]);
        break;

    case 'get_profile':
        $uid = intval($_GET['user_id'] ?? 0);
        $p = getProfile($conn, $uid);
        echo json_encode($p);
        break;

    case 'update_avatar':
        $uid    = intval($body['user_id'] ?? 0);
        $avatar = $conn->real_escape_string($body['avatar'] ?? '');
        // Add column if not exists
        $conn->query("ALTER TABLE profiles ADD COLUMN IF NOT EXISTS avatar MEDIUMTEXT");
        $conn->query("INSERT INTO profiles (user_id, avatar, last_updated) VALUES ($uid,'$avatar',NOW())
            ON DUPLICATE KEY UPDATE avatar='$avatar', last_updated=NOW()");
        echo json_encode(['success'=>true]);
        break;

    case 'update_banner':
        $uid    = intval($body['user_id'] ?? 0);
        $banner = $conn->real_escape_string($body['banner'] ?? '');
        $conn->query("ALTER TABLE profiles ADD COLUMN IF NOT EXISTS banner MEDIUMTEXT");
        $conn->query("INSERT INTO profiles (user_id, banner, last_updated) VALUES ($uid,'$banner',NOW())
            ON DUPLICATE KEY UPDATE banner='$banner', last_updated=NOW()");
        echo json_encode(['success'=>true]);
        break;

    case 'get_suggestions':
        $uid = intval($_GET['user_id'] ?? 0);
        // Show all users except self and banned
        $excl = [$uid];
        $r = $conn->query("SELECT user_id FROM banned");
        if ($r) while($row=$r->fetch_assoc()) $excl[] = intval($row['user_id']);
        $excl = implode(',', array_unique($excl));
        $r = $conn->query("SELECT user_id,first_name,last_name FROM users WHERE user_id NOT IN ($excl) ORDER BY RAND() LIMIT 20");
        $out = [];
        if ($r) while($row=$r->fetch_assoc()) {
            $p = getProfile($conn, $row['user_id']);
            $row['dob']         = $p['dob']         ?? '';
            $row['gender']      = $p['gender']       ?? '';
            $row['location']    = $p['location']     ?? '';
            $row['fav_brand']   = $p['fav_brand']    ?? '';
            $row['fav_event']   = $p['fav_event']    ?? '';
            $row['description'] = $p['description']  ?? '';
            $out[] = $row;
        }
        echo json_encode($out);
        break;

    case 'like_user':
        $uid = intval($body['user_id']       ?? 0);
        $lid = intval($body['liked_user_id'] ?? 0);
        $conn->query("INSERT IGNORE INTO likes (user_id,liked_user_id,created_at) VALUES ($uid,$lid,NOW())");
        $chk = $conn->query("SELECT like_id FROM likes WHERE user_id=$lid AND liked_user_id=$uid LIMIT 1");
        $match = ($chk && $chk->num_rows > 0);
        if ($match) {
            $a=min($uid,$lid); $b=max($uid,$lid);
            $conn->query("INSERT IGNORE INTO links ($link1,$link2,status,created_at) VALUES ($a,$b,'active',NOW())");
        }
        echo json_encode(['match'=>$match]);
        break;

    case 'skip_user':
        $uid = intval($body['user_id']         ?? 0);
        $sid = intval($body['skipped_user_id'] ?? 0);
        $conn->query("INSERT IGNORE INTO skips (user_id,skipped_user_id,created_at) VALUES ($uid,$sid,NOW())");
        echo json_encode(['success'=>true]);
        break;

    case 'reset_swipes':
        $uid = intval($body['user_id'] ?? 0);
        $conn->query("DELETE FROM skips WHERE user_id=$uid");
        $conn->query("DELETE FROM likes WHERE user_id=$uid");
        echo json_encode(['success'=>true]);
        break;

    case 'get_links':
        $uid = intval($_GET['user_id'] ?? 0);
        $r = $conn->query("SELECT link_id,$link1,$link2,status FROM links WHERE $link1=$uid OR $link2=$uid ORDER BY created_at DESC");
        $out = [];
        if ($r) while($row=$r->fetch_assoc()) {
            $oid = ($row[$link1]==$uid) ? $row[$link2] : $row[$link1];
            $ur  = $conn->query("SELECT first_name,last_name FROM users WHERE user_id=".intval($oid)." LIMIT 1");
            $udata = ($ur && $ur->num_rows>0) ? $ur->fetch_assoc() : ['first_name'=>'?','last_name'=>''];
            $p   = getProfile($conn, $oid);
            $out[] = [
                'link_id'      => $row['link_id'],
                'status'       => $row['status'],
                'other_user_id'=> $oid,
                'first_name'   => $udata['first_name'],
                'last_name'    => $udata['last_name'],
                'fav_brand'    => $p['fav_brand'] ?? '',
                'fav_event'    => $p['fav_event'] ?? '',
                'location'     => $p['location']  ?? '',
            ];
        }
        echo json_encode($out);
        break;

    case 'get_conversations':
        $uid = intval($_GET['user_id'] ?? 0);
        $r = $conn->query("SELECT link_id,$link1,$link2 FROM links WHERE ($link1=$uid OR $link2=$uid) AND status='active'");
        $out = [];
        if ($r) while($row=$r->fetch_assoc()) {
            $oid = ($row[$link1]==$uid) ? $row[$link2] : $row[$link1];
            $lid = $row['link_id'];
            $ur  = $conn->query("SELECT first_name,last_name FROM users WHERE user_id=".intval($oid)." LIMIT 1");
            $udata = ($ur && $ur->num_rows>0) ? $ur->fetch_assoc() : ['first_name'=>'?','last_name'=>''];
            $mr  = $conn->query("SELECT message_body FROM messages WHERE link_id=$lid ORDER BY sent_at DESC LIMIT 1");
            $last= ($mr && $mr->num_rows>0) ? $mr->fetch_assoc()['message_body'] : '';
            $out[] = [
                'link_id'       => $lid,
                'other_user_id' => $oid,
                'first_name'    => $udata['first_name'],
                'last_name'     => $udata['last_name'],
                'last_message'  => $last,
            ];
        }
        echo json_encode($out);
        break;

    case 'get_messages':
        $uid = intval($_GET['user_id']       ?? 0);
        $oid = intval($_GET['other_user_id'] ?? 0);
        $r   = $conn->query("SELECT * FROM messages WHERE (sender_id=$uid AND receiver_id=$oid) OR (sender_id=$oid AND receiver_id=$uid) ORDER BY sent_at ASC LIMIT 100");
        $out = [];
        if ($r) while($row=$r->fetch_assoc()) $out[] = $row;
        echo json_encode($out);
        break;

    case 'send_message':
        $sid = intval($body['sender_id']   ?? 0);
        $rid = intval($body['receiver_id'] ?? 0);
        $lid = intval($body['link_id']     ?? 0);
        $msg = $conn->real_escape_string($body['message_body'] ?? '');
        if (!$msg) { echo json_encode(['error'=>'Empty']); break; }
        $conn->query("INSERT INTO messages (sender_id,receiver_id,link_id,message_body,sent_at) VALUES ($sid,$rid,$lid,'$msg',NOW())");
        echo json_encode(['message_id'=>$conn->insert_id]);
        break;

    case 'get_events':
        $r = $conn->query("SHOW TABLES LIKE 'events'");
        if (!$r||$r->num_rows===0) { echo json_encode([]); break; }
        $r = $conn->query("SELECT * FROM events ORDER BY date ASC");
        $out = [];
        if ($r) while($row=$r->fetch_assoc()) $out[] = $row;
        echo json_encode($out);
        break;

    case 'add_event':
        $r = $conn->query("SHOW TABLES LIKE 'events'");
        if (!$r||$r->num_rows===0) {
            $conn->query("CREATE TABLE events (event_id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(255), date DATE, location VARCHAR(255), lat DECIMAL(10,6), lng DECIMAL(10,6), description TEXT, created_at DATETIME DEFAULT NOW())");
        }
        $name=$conn->real_escape_string($body['name']??'');
        $date=$conn->real_escape_string($body['date']??'');
        $loc =$conn->real_escape_string($body['location']??'');
        $lat =floatval($body['lat']??0);
        $lng =floatval($body['lng']??0);
        $desc=$conn->real_escape_string($body['description']??'');
        $conn->query("INSERT INTO events (name,date,location,lat,lng,description) VALUES ('$name','$date','$loc',$lat,$lng,'$desc')");
        echo json_encode(['event_id'=>$conn->insert_id,'success'=>true]);
        break;

    case 'get_likes':
        $uid = intval($_GET['user_id'] ?? 0);
        $r = $conn->query("SELECT liked_user_id FROM likes WHERE user_id=$uid");
        $out = [];
        if ($r) while($row=$r->fetch_assoc()) {
            $oid = intval($row['liked_user_id']);
            $ur = $conn->query("SELECT first_name,last_name FROM users WHERE user_id=$oid LIMIT 1");
            $udata = ($ur && $ur->num_rows>0) ? $ur->fetch_assoc() : ['first_name'=>'?','last_name'=>''];
            $p = getProfile($conn, $oid);
            $a=min($uid,$oid); $b=max($uid,$oid);
            $lr = $conn->query("SELECT link_id FROM links WHERE ($link1=$a AND $link2=$b) LIMIT 1");
            $link_id = ($lr && $lr->num_rows>0) ? $lr->fetch_assoc()['link_id'] : null;
            $out[] = ['other_user_id'=>$oid,'first_name'=>$udata['first_name'],'last_name'=>$udata['last_name'],'fav_brand'=>$p['fav_brand']??'','fav_event'=>$p['fav_event']??'','location'=>$p['location']??'','matched'=>$link_id?true:false,'link_id'=>$link_id];
        }
        echo json_encode($out);
        break;

    case 'delete_message':
        $mid = intval($body['message_id'] ?? 0);
        $uid = intval($body['user_id'] ?? 0);
        // Check if deleted column exists, add if not
        $dc = $conn->query("SHOW COLUMNS FROM messages LIKE 'deleted'");
        if ($dc && $dc->num_rows === 0) {
            $conn->query("ALTER TABLE messages ADD COLUMN deleted TINYINT(1) DEFAULT 0");
        }
        $conn->query("UPDATE messages SET message_body='__deleted__', deleted=1 WHERE message_id=$mid AND sender_id=$uid");
        echo json_encode(['success'=>true]);
        break;

    case 'search_users':
        $q       = $conn->real_escape_string($_GET['q']       ?? '');
        $gender  = $conn->real_escape_string($_GET['gender']  ?? '');
        $brand   = $conn->real_escape_string($_GET['brand']   ?? '');
        $event   = $conn->real_escape_string($_GET['event']   ?? '');
        $location= $conn->real_escape_string($_GET['location']?? '');

        $where = "1=1";
        if ($q)  $where .= " AND (u.first_name LIKE '%$q%' OR u.last_name LIKE '%$q%' OR u.email LIKE '%$q%')";
        if ($gender)   $where .= " AND p.gender = '$gender'";
        if ($brand)    $where .= " AND p.fav_brand LIKE '%$brand%'";
        if ($event)    $where .= " AND p.fav_event LIKE '%$event%'";
        if ($location) $where .= " AND p.location LIKE '%$location%'";

        $r = $conn->query("SELECT u.user_id, u.first_name, u.last_name, p.gender, p.fav_brand, p.fav_event, p.location
            FROM users u
            LEFT JOIN profiles p ON p.user_id = u.user_id
            WHERE $where LIMIT 20");
        $out = [];
        if ($r) while($row=$r->fetch_assoc()) $out[] = $row;
        echo json_encode($out);
        break;

    case 'admin_get_users':
        $r = $conn->query("SELECT user_id,first_name,last_name,email,user_type FROM users ORDER BY user_id DESC");
        $out = [];
        if ($r) while($row=$r->fetch_assoc()) {
            $p = getProfile($conn, $row['user_id']);
            $row['fav_brand'] = $p['fav_brand'] ?? '';
            $row['fav_event'] = $p['fav_event'] ?? '';
            $row['banned']    = isBanned($conn, $row['user_id']) ? 1 : 0;
            $out[] = $row;
        }
        echo json_encode($out);
        break;

    case 'admin_stats':
        $lr = $conn->query("SELECT COUNT(*) AS c FROM links");
        $mr = $conn->query("SELECT COUNT(*) AS c FROM messages");
        $ur = $conn->query("SELECT COUNT(*) AS c FROM users");
        echo json_encode([
            'links'    => ($lr ? $lr->fetch_assoc()['c'] : 0),
            'messages' => ($mr ? $mr->fetch_assoc()['c'] : 0),
            'users'    => ($ur ? $ur->fetch_assoc()['c'] : 0),
        ]);
        break;

    case 'admin_ban':
        $uid    = intval($body['user_id']  ?? 0);
        $reason = $conn->real_escape_string($body['reason'] ?? 'Admin ban');
        $admin  = intval($body['admin_id'] ?? 0);
        $conn->query("INSERT IGNORE INTO banned (user_id,reason,admin_id,banned_at) VALUES ($uid,'$reason',$admin,NOW())");
        echo json_encode(['success'=>true]);
        break;

    case 'admin_unban':
        $uid = intval($body['user_id'] ?? 0);
        $conn->query("DELETE FROM banned WHERE user_id=$uid");
        echo json_encode(['success'=>true]);
        break;

    default:
        echo json_encode(['error'=>'unknown action: '.$action]);
}
$conn->close();
?>
