<?php
declare(strict_types=1);

// ── Session sécurisée ────────────────────────────────────────────────────────
ini_set('session.cookie_httponly', '1');
ini_set('session.cookie_samesite', 'Strict');
ini_set('session.use_strict_mode', '1');
ini_set('session.gc_maxlifetime', '7200');
session_start();

require __DIR__ . '/../app/core.php';

// Types de paiement intégrés (toujours présents, utilisés dans export et fiches)
const SYSTEM_RECEIPT_TYPES = ['Assurance', 'Bibliotheque', 'Examen', 'Inscription', 'Mensualite', 'Photocopie', 'Uniforme'];

// ── Authentification ─────────────────────────────────────────────────────────
$auth = load_auth();

// Première ouverture : aucun utilisateur → page de setup
if (empty($auth['users'])) {
    handle_setup();
    exit;
}

// Déconnexion
if (($_GET['action'] ?? '') === 'logout') {
    session_destroy();
    header('Location: ?');
    exit;
}

// Tentative de login
if (!isset($_SESSION['auth_user'])) {
    handle_login($auth);
    exit;
}

// ── Application principale ───────────────────────────────────────────────────
$store  = load_store();
$action = input_string('action', 'dashboard');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    match ($action) {
        'save_settings'    => save_settings($store),
        'add_class'        => add_class($store),
        'add_student'      => add_student($store),
        'add_payment'      => add_payment($store),
        'add_receipt_type'    => add_receipt_type($store),
        'add_receipt_label'   => add_receipt_label($store),
        'delete_receipt_type' => delete_receipt_type($store),
        'delete_receipt_label'=> delete_receipt_label($store),
        'add_expense'      => add_expense($store),
        'add_expense_label'=> add_expense_label($store),
        'delete'           => delete_item($store),
        'save_template'    => save_template($store),
        'add_user'         => handle_add_user(),
        'delete_user'      => handle_delete_user(),
        'change_password'  => handle_change_password(),
        default            => null,
    };
}

if ($action === 'export_month') { export_month($store); }
if ($action === 'export_year')  { export_year($store); }
if ($action === 'export_class') { export_class($store); }
if ($action === 'export_fiche') { export_fiche($store); }

render_page($store, $action);

// ── Handlers auth ────────────────────────────────────────────────────────────

function handle_setup(): void
{
    $error = '';
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && isset($_POST['setup'])) {
        $username = trim((string)($_POST['username'] ?? ''));
        $password = (string)($_POST['password'] ?? '');
        $confirm  = (string)($_POST['confirm'] ?? '');
        if ($password !== $confirm) {
            $error = 'Les mots de passe ne correspondent pas.';
        } else {
            $error = auth_add_user($username, $password, 'admin');
            if ($error === '') {
                header('Location: ?');
                exit;
            }
        }
    }
    render_auth_page('Configuration initiale', function () use ($error): void {
        ?>
        <h2>Créer le compte administrateur</h2>
        <p style="color:var(--muted);margin-bottom:20px">Première ouverture — définissez vos identifiants.</p>
        <?php if ($error !== ''): ?>
            <div class="auth-error"><?= h($error) ?></div>
        <?php endif; ?>
        <form method="post" class="auth-form" autocomplete="off">
            <input type="hidden" name="setup" value="1">
            <label>Nom d'utilisateur<input name="username" required autofocus autocomplete="username"></label>
            <label>Mot de passe<input type="password" name="password" required autocomplete="new-password" placeholder="8 caractères minimum"></label>
            <label>Confirmer le mot de passe<input type="password" name="confirm" required autocomplete="new-password"></label>
            <button type="submit">Créer le compte</button>
        </form>
        <?php
    });
}

function handle_login(array $auth): void
{
    $error = '';
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && isset($_POST['login'])) {
        if (!csrf_verify()) {
            $error = 'Requête invalide, veuillez réessayer.';
        } else {
            $username = trim((string)($_POST['username'] ?? ''));
            $password = (string)($_POST['password'] ?? '');
            $idx      = auth_find_user($auth, $username);
            if ($idx !== false && auth_is_locked($auth['users'][$idx])) {
                $error = 'Compte temporairement bloqué. Réessayez dans 15 minutes.';
            } elseif (auth_attempt($username, $password)) {
                session_regenerate_id(true);
                $fresh = load_auth();
                $fidx  = auth_find_user($fresh, $username);
                $_SESSION['auth_user'] = [
                    'username' => $username,
                    'role'     => (string)($fresh['users'][$fidx]['role'] ?? 'user'),
                ];
                header('Location: ?');
                exit;
            } else {
                $error = 'Identifiants incorrects.';
            }
        }
    }
    render_auth_page('Connexion', function () use ($error): void {
        ?>
        <h2>Connexion</h2>
        <?php if ($error !== ''): ?>
            <div class="auth-error"><?= h($error) ?></div>
        <?php endif; ?>
        <form method="post" class="auth-form">
            <input type="hidden" name="login" value="1">
            <input type="hidden" name="csrf_token" value="<?= h(csrf_token()) ?>">
            <label>Nom d'utilisateur<input name="username" required autofocus autocomplete="username"></label>
            <label>Mot de passe<input type="password" name="password" required autocomplete="current-password"></label>
            <button type="submit">Se connecter</button>
        </form>
        <?php
    });
}

function handle_add_user(): void
{
    if (current_role() !== 'admin') {
        redirect_to('?action=users');
    }
    if (!csrf_verify()) {
        redirect_to('?action=users&err=csrf');
    }
    $username = trim(input_string('username'));
    $password = (string)($_POST['password'] ?? '');
    $role     = in_array(input_string('role'), ['admin', 'user'], true) ? input_string('role') : 'user';
    $err      = auth_add_user($username, $password, $role);
    redirect_to('?action=users' . ($err !== '' ? '&err=' . urlencode($err) : '&ok=1'));
}

function handle_delete_user(): void
{
    if (current_role() !== 'admin') {
        redirect_to('?action=users');
    }
    if (!csrf_verify()) {
        redirect_to('?action=users&err=csrf');
    }
    $username = input_string('username');
    if ($username === current_user()['username']) {
        redirect_to('?action=users&err=' . urlencode('Impossible de supprimer votre propre compte.'));
    }
    auth_delete_user($username);
    redirect_to('?action=users&ok=1');
}

function handle_change_password(): void
{
    if (!csrf_verify()) {
        redirect_to('?action=users&err=csrf');
    }
    $old = (string)($_POST['old_password'] ?? '');
    $new = (string)($_POST['new_password'] ?? '');
    $err = auth_change_password(current_user()['username'], $old, $new);
    redirect_to('?action=users' . ($err !== '' ? '&err=' . urlencode($err) : '&ok=1'));
}

function render_auth_page(string $title, callable $body): void
{
    ?><!doctype html>
<html lang="fr">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= h($title) ?> — Caisse Ecole</title>
    <style>
        *{box-sizing:border-box;margin:0;padding:0}
        body{font-family:Arial,Helvetica,sans-serif;background:#f4f7fb;color:#18212f;min-height:100vh;display:flex;align-items:center;justify-content:center}
        .auth-card{background:#fff;border:1px solid #d8dee8;border-radius:12px;padding:40px;width:100%;max-width:400px;box-shadow:0 4px 24px rgba(0,0,0,.07)}
        .auth-card h2{font-size:20px;margin-bottom:8px}
        .auth-form{display:flex;flex-direction:column;gap:16px;margin-top:24px}
        .auth-form label{display:flex;flex-direction:column;gap:6px;font-size:14px;font-weight:600}
        .auth-form input{border:1px solid #d8dee8;border-radius:6px;padding:9px 12px;font-size:14px;outline:none}
        .auth-form input:focus{border-color:#0f766e;box-shadow:0 0 0 3px rgba(15,118,110,.15)}
        .auth-form button{background:#0f766e;color:#fff;border:none;border-radius:6px;padding:10px;font-size:14px;font-weight:600;cursor:pointer;margin-top:4px}
        .auth-form button:hover{background:#0d6460}
        .auth-error{background:#fef2f2;border:1px solid #fca5a5;border-radius:6px;padding:10px 14px;font-size:13px;color:#b42318;margin-bottom:4px}
        .brand{font-size:22px;font-weight:700;color:#0f766e;margin-bottom:24px}
    </style>
</head>
<body>
<div class="auth-card">
    <div class="brand">Caisse Ecole</div>
    <?php $body(); ?>
</div>
</body>
</html><?php
}

function save_settings(array &$store): never
{
    $store['settings'] = array_replace($store['settings'], [
        'school_name' => input_string('school_name'),
        'address' => input_string('address'),
        'phone' => input_string('phone'),
        'currency' => input_string('currency', 'fcfa'),
        'opening_balance' => (float)input_string('opening_balance', '0'),
    ]);
    save_store($store);
    redirect_to('?action=settings&ok=1');
}

function add_class(array &$store): never
{
    $name = input_string('name');
    if ($name !== '') {
        $store['classes'][] = [
            'id' => next_id($store, 'classes'),
            'name' => $name,
            'monthly_fee' => (float)input_string('monthly_fee', '0'),
            'exam_type' => input_string('exam_type', ''),
            'exam_fee'  => (float)input_string('exam_fee', '0'),
        ];
        save_store($store);
    }
    redirect_to('?action=classes');
}

function add_student(array &$store): never
{
    $classId = input_int('class_id');
    $className = find_class_name($store, $classId);
    $store['students'][] = [
        'id' => next_id($store, 'students'),
        'matricule' => input_string('matricule') ?: 'ELV-' . date('Y') . '-' . str_pad((string)$store['counters']['students'], 4, '0', STR_PAD_LEFT),
        'full_name' => input_string('full_name'),
        'class_id' => $classId,
        'class_name' => $className,
        'school_year' => input_string('school_year', date('Y') . '-' . ((int)date('Y') + 1)),
        'status' => input_string('status', 'actif'),
    ];
    save_store($store);
    redirect_to('?action=students');
}

function add_payment(array &$store): never
{
    $studentId = input_int('student_id');
    $payerName = input_string('payer_name');
    $className = input_string('class_name');
    foreach ($store['students'] as $student) {
        if ((int)$student['id'] === $studentId) {
            $payerName = (string)$student['full_name'];
            $className = (string)$student['class_name'];
        }
    }
    $amount = (float)input_string('amount', '0');

    $store['payments'][] = [
        'id' => next_id($store, 'payments'),
        'date' => input_string('date', date('Y-m-d')),
        'piece_no' => input_string('piece_no'),
        'student_id' => $studentId,
        'payer_name' => $payerName,
        'class_name' => $className,
        'paid_month' => input_string('paid_month'),
        'year' => input_int('year', (int)date('Y')),
        'type' => input_string('type', 'Mensualite'),
        'description' => input_string('description'),
        'amount' => $amount,
    ];
    save_store($store);
    redirect_to('?action=payments');
}

function add_receipt_type(array &$store): never
{
    $type = input_string('receipt_type');
    if ($type !== '') {
        $types = receipt_types($store);
        if (!in_array($type, $types, true)) {
            $types[] = $type;
            sort($types, SORT_NATURAL | SORT_FLAG_CASE);
            $store['settings']['receipt_types'] = $types;
            save_store($store);
        }
    }
    redirect_to('?action=payments');
}

function add_receipt_label(array &$store): never
{
    $label = input_string('receipt_label');
    if ($label !== '') {
        $labels = receipt_labels($store);
        if (!in_array($label, $labels, true)) {
            $labels[] = $label;
            sort($labels, SORT_NATURAL | SORT_FLAG_CASE);
            $store['settings']['receipt_labels'] = $labels;
            save_store($store);
        }
    }
    redirect_to('?action=payments');
}

function delete_receipt_type(array &$store): never
{
    $type = input_string('receipt_type');
    if ($type !== '' && !in_array($type, SYSTEM_RECEIPT_TYPES, true)) {
        $store['settings']['receipt_types'] = array_values(array_filter(
            $store['settings']['receipt_types'] ?? [],
            fn(string $t): bool => $t !== $type
        ));
        save_store($store);
    }
    redirect_to('?action=payments');
}

function delete_receipt_label(array &$store): never
{
    $label = input_string('receipt_label');
    if ($label !== '') {
        $store['settings']['receipt_labels'] = array_values(array_filter(
            $store['settings']['receipt_labels'] ?? [],
            fn(string $l): bool => $l !== $label
        ));
        save_store($store);
    }
    redirect_to('?action=payments');
}

function add_expense_label(array &$store): never
{
    $label = input_string('expense_label');
    if ($label !== '') {
        $labels = expense_labels($store);
        if (!in_array($label, $labels, true)) {
            $labels[] = $label;
            sort($labels, SORT_NATURAL | SORT_FLAG_CASE);
            $store['settings']['expense_labels'] = $labels;
            save_store($store);
        }
    }
    redirect_to('?action=expenses');
}

function add_expense(array &$store): never
{
    $store['expenses'][] = [
        'id' => next_id($store, 'expenses'),
        'date' => input_string('date', date('Y-m-d')),
        'piece_no' => input_string('piece_no'),
        'category' => input_string('category', 'Autres'),
        'description' => input_string('description'),
        'amount' => (float)input_string('amount', '0'),
    ];
    save_store($store);
    redirect_to('?action=expenses');
}

function delete_item(array &$store): never
{
    $bucket = input_string('bucket');
    $id = input_int('id');
    if (in_array($bucket, ['classes', 'students', 'payments', 'expenses'], true)) {
        $store[$bucket] = array_values(array_filter($store[$bucket], fn(array $item): bool => (int)$item['id'] !== $id));
        save_store($store);
    }
    redirect_to('?action=' . ($bucket === 'classes' ? 'classes' : $bucket));
}

function render_page(array $store, string $action): void
{
    $valid = ['dashboard', 'students', 'student_fiche', 'classes', 'payments', 'expenses', 'reports', 'settings', 'templates', 'users'];
    if (!in_array($action, $valid, true)) {
        $action = 'dashboard';
    }
    $user = current_user();
    ?><!doctype html>
<html lang="fr">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Caisse Ecole</title>
    <link rel="stylesheet" href="style.css">
    <link href="https://cdn.jsdelivr.net/npm/tom-select@2.3.1/dist/css/tom-select.css" rel="stylesheet">
    <script src="https://cdn.jsdelivr.net/npm/tom-select@2.3.1/dist/js/tom-select.complete.min.js"></script>
</head>
<body>
<aside class="sidebar">
    <div class="brand">Caisse Ecole</div>
    <nav>
        <?= nav_link('dashboard', 'Tableau de bord', $action) ?>
        <?= nav_link('payments', 'Recettes', $action) ?>
        <?= nav_link('expenses', 'Depenses', $action) ?>
        <?= nav_link('students', 'Eleves', $action) ?>
        <?= nav_link('classes', 'Classes', $action) ?>
        <?= nav_link('reports', 'Exports', $action) ?>
        <?= nav_link('templates', 'Modeles export', $action) ?>
        <?= nav_link('settings', 'Etablissement', $action) ?>
        <?= nav_link('users', 'Utilisateurs', $action) ?>
    </nav>
    <div class="sidebar-footer">
        <span class="sidebar-user"><?= h($user['username'] ?? '') ?><?= ($user['role'] ?? '') === 'admin' ? ' <small>(admin)</small>' : '' ?></span>
        <a href="?action=logout" class="logout-link" onclick="return confirm('Se déconnecter ?')">Déconnexion</a>
    </div>
</aside>
<main class="main">
    <?php
    match ($action) {
        'payments'      => view_payments($store),
        'expenses'      => view_expenses($store),
        'students'      => view_students($store),
        'student_fiche' => view_student_fiche($store),
        'classes'       => view_classes($store),
        'reports'       => view_reports($store),
        'settings'      => view_settings($store),
        'templates'     => view_templates($store),
        'users'         => view_users(),
        default         => view_dashboard($store),
    };
    ?>
</main>
<script src="app.js"></script>
</body>
</html><?php
}

function nav_link(string $action, string $label, string $current): string
{
    return '<a class="' . ($action === $current ? 'active' : '') . '" href="?action=' . $action . '">' . h($label) . '</a>';
}

function view_dashboard(array $store): void
{
    $year = input_int('year', (int)date('Y'));
    $month = input_int('month', (int)date('n'));
    $summary = monthly_summary($store, $year, $month);
    ?>
    <header class="page-head">
        <div>
            <h1>Tableau de bord</h1>
            <p><?= h($store['settings']['school_name']) ?> - journal de caisse automatise</p>
        </div>
        <?= period_form($year, $month, 'dashboard') ?>
    </header>
    <section class="metrics">
        <div><span>Solde reporte</span><strong><?= money($summary['opening']) ?></strong></div>
        <div><span>Recettes</span><strong><?= money($summary['receipt_total']) ?></strong></div>
        <div><span>Depenses</span><strong><?= money($summary['expense_total']) ?></strong></div>
        <div><span>Solde final</span><strong><?= money($summary['closing']) ?></strong></div>
    </section>
    <section class="split">
        <div>
            <h2>Dernieres recettes</h2>
            <?= mini_table($summary['receipts'], ['date' => 'Date', 'piece_no' => 'Piece', 'payer_name' => 'Nom', 'amount' => 'Montant']) ?>
        </div>
        <div>
            <h2>Dernieres depenses</h2>
            <?= mini_table($summary['expenses'], ['date' => 'Date', 'piece_no' => 'Piece', 'description' => 'Libelle', 'amount' => 'Montant']) ?>
        </div>
    </section>
    <?php
}

function period_form(int $year, int $month, string $action): string
{
    $months = month_names();
    $html = '<form class="period" method="get"><input type="hidden" name="action" value="' . h($action) . '">';
    $html .= '<select name="month">';
    foreach ($months as $id => $name) {
        $html .= '<option value="' . $id . '"' . ($id === $month ? ' selected' : '') . '>' . h($name) . '</option>';
    }
    $html .= '</select><input name="year" type="number" value="' . h($year) . '"><button>Afficher</button></form>';
    return $html;
}

function mini_table(array $rows, array $columns): string
{
    $rows = array_slice($rows, -8);
    $html = '<table><thead><tr>';
    foreach ($columns as $label) $html .= '<th>' . h($label) . '</th>';
    $html .= '</tr></thead><tbody>';
    foreach ($rows as $row) {
        $html .= '<tr>';
        foreach ($columns as $key => $label) {
            $value = $key === 'amount' ? money($row[$key] ?? 0) : ($row[$key] ?? '');
            $html .= '<td>' . h($value) . '</td>';
        }
        $html .= '</tr>';
    }
    if (!$rows) $html .= '<tr><td colspan="' . count($columns) . '">Aucune donnee</td></tr>';
    return $html . '</tbody></table>';
}

function view_payments(array $store): void
{
    $filtered = filter_rows_by_period($store['payments']);
    $classFees     = [];
    $classExamFees = [];
    foreach ($store['classes'] as $class) {
        $classFees[(string)$class['name']]     = (float)($class['monthly_fee'] ?? 0);
        $classExamFees[(string)$class['name']] = (float)($class['exam_fee'] ?? 0);
    }
    $receiptTypes = receipt_types($store);
    $receiptLabels = receipt_labels($store);
    ?>
    <header class="page-head"><div><h1>Recettes</h1><p>Saisie des paiements, mensualites et recettes libres.</p></div></header>
    <section class="panel">
        <h2>Nouvelle recette</h2>
        <form class="grid-form" method="post">
            <input type="hidden" name="action" value="add_payment">
            <label>Date <input type="date" name="date" value="<?= h(date('Y-m-d')) ?>" required></label>
            <label>Piece <input name="piece_no" placeholder="N°001"></label>
            <label>Eleve existant 
                <select name="student_id" id="payment-student" placeholder="Rechercher (nom, prénom...)">
                    <option value="0">Recette libre</option>
                    <?php foreach ($store['students'] as $student): ?>
                        <option value="<?= h($student['id']) ?>" data-name="<?= h($student['full_name']) ?>" data-class="<?= h($student['class_name']) ?>" data-fee="<?= h(class_monthly_fee($store, (string)$student['class_name'])) ?>" data-exam-fee="<?= h(class_exam_fee($store, (string)$student['class_name'])) ?>"><?= h(student_label($student)) ?></option>
                    <?php endforeach; ?>
                </select>
            </label>
            <label>Nom / payeur <input name="payer_name"></label>
            <label>Classe <input name="class_name" list="classes"></label>
            <label>Mois paye <select name="paid_month"><?php foreach (month_names() as $name): ?><option><?= h($name) ?></option><?php endforeach; ?></select></label>
            <label>Annee <input type="number" name="year" value="<?= h(date('Y')) ?>"></label>
            <label>Type <select name="type"><?php foreach ($receiptTypes as $type): ?><option <?= $type === 'Mensualite' ? 'selected' : '' ?>><?= h($type) ?></option><?php endforeach; ?></select></label>
            <label class="wide">Libelle
                <select name="description" id="payment-label">
                    <option value=""></option>
                    <?php foreach ($receiptLabels as $label): ?>
                        <option value="<?= h($label) ?>"><?= h($label) ?></option>
                    <?php endforeach; ?>
                </select>
            </label>
            <label>Montant <input type="number" name="amount" id="payment-amount" list="class-amounts" min="0" step="1" required placeholder="Saisir ou choisir"></label>
            <button>Enregistrer</button>
        </form>
    </section>
    <section class="panel">
        <h2>Types de recettes</h2>
        <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px">
            <?php foreach ($receiptTypes as $type): ?>
                <span style="display:inline-flex;align-items:center;gap:4px;padding:3px 10px;border-radius:20px;font-size:13px;background:var(--surface2,#f3f4f6);border:1px solid #d8dee8">
                    <?= h($type) ?>
                    <?php if (!in_array($type, SYSTEM_RECEIPT_TYPES, true)): ?>
                        <form method="post" style="display:inline;margin:0">
                            <input type="hidden" name="action" value="delete_receipt_type">
                            <input type="hidden" name="receipt_type" value="<?= h($type) ?>">
                            <button type="submit" title="Supprimer" style="background:none;border:none;cursor:pointer;color:#999;font-size:14px;padding:0;line-height:1" onclick="return confirm('Supprimer le type &quot;<?= h(addslashes($type)) ?>&quot; ?')">&times;</button>
                        </form>
                    <?php endif; ?>
                </span>
            <?php endforeach; ?>
        </div>
        <form class="inline-form" method="post">
            <input type="hidden" name="action" value="add_receipt_type">
            <label>Nouveau type <input name="receipt_type" placeholder="Ex: Cantine"></label>
            <button>Ajouter</button>
        </form>
    </section>
    <section class="panel">
        <h2>Libellés de recettes</h2>
        <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px">
            <?php foreach ($receiptLabels as $label): ?>
                <span style="display:inline-flex;align-items:center;gap:4px;padding:3px 10px;border-radius:20px;font-size:13px;background:var(--surface2,#f3f4f6);border:1px solid #d8dee8">
                    <?= h($label) ?>
                    <form method="post" style="display:inline;margin:0">
                        <input type="hidden" name="action" value="delete_receipt_label">
                        <input type="hidden" name="receipt_label" value="<?= h($label) ?>">
                        <button type="submit" title="Supprimer" style="background:none;border:none;cursor:pointer;color:#999;font-size:14px;padding:0;line-height:1" onclick="return confirm('Supprimer le libellé &quot;<?= h(addslashes($label)) ?>&quot; ?')">&times;</button>
                    </form>
                </span>
            <?php endforeach; ?>
        </div>
        <form class="inline-form" method="post">
            <input type="hidden" name="action" value="add_receipt_label">
            <label>Nouveau libellé <input name="receipt_label" placeholder="Ex: Frais cantine"></label>
            <button>Ajouter</button>
        </form>
    </section>
    <datalist id="classes"><?php foreach ($store['classes'] as $class): ?><option value="<?= h($class['name']) ?>"><?php endforeach; ?></datalist>
    <datalist id="class-amounts">
        <?php foreach ($store['classes'] as $class): ?>
            <?php if ((float)($class['monthly_fee'] ?? 0) > 0): ?>
                <option value="<?= h((int)$class['monthly_fee']) ?>"><?= h($class['name'] . ' - ' . money($class['monthly_fee'])) ?></option>
            <?php endif; ?>
        <?php endforeach; ?>
    </datalist>
    <script>
        window.classFees     = <?= json_encode($classFees,     JSON_UNESCAPED_UNICODE) ?>;
        window.classExamFees = <?= json_encode($classExamFees, JSON_UNESCAPED_UNICODE) ?>;
        window.allReceiptLabels = <?= json_encode($receiptLabels, JSON_UNESCAPED_UNICODE) ?>;

        var typeLabels = {
            'Mensualite':        ['Mensualite du mois', 'Avance mensualite'],
            'Inscription':       ['Inscription annuelle'],
            'Uniforme':          ['Achat uniforme'],
            'Photocopie':        ['Frais photocopie'],
            'Bibliotheque':      ['Frais bibliotheque'],
            'Assurance':         ['Frais assurance'],
            'Examen':            ['Frais examen'],
            'Transport':         ['Paiement transport'],
            'Frais de dossier':  ['Frais de dossier'],
            'Versement special': ['Versement special'],
            'Avance mensualite': ['Avance mensualite'],
            'Autre recette':     ['Autre recette'],
        };

        document.addEventListener('DOMContentLoaded', function() {
            if (typeof TomSelect === 'undefined') return;

            if (document.getElementById('payment-student')) {
                new TomSelect('#payment-student', {
                    create: false,
                    sortField: { field: "text", direction: "asc" },
                    placeholder: "Rechercher un élève...",
                    allowEmptyOption: true
                });
            }

            var labelTs = null;
            if (document.getElementById('payment-label')) {
                labelTs = new TomSelect('#payment-label', {
                    create: true,
                    persist: false,
                    placeholder: 'Saisir ou choisir un libellé',
                    allowEmptyOption: true,
                    createOnBlur: true,
                });
            }

            var studentSel = document.getElementById('payment-student');
            var typeSel    = document.querySelector('select[name="type"]');
            var amountInp  = document.getElementById('payment-amount');

            function updateLabelOptions() {
                if (!labelTs || !typeSel) return;
                var type = typeSel.value;
                var labels = typeLabels[type] || window.allReceiptLabels || [];
                var current = labelTs.getValue();
                labelTs.clearOptions();
                labels.forEach(function(lbl) {
                    labelTs.addOption({ value: lbl, text: lbl });
                });
                labelTs.refreshOptions(false);
                if (current) labelTs.setValue(current, true);
            }

            function autoFillAmount() {
                if (!studentSel || !typeSel || !amountInp) return;
                var opt = studentSel.options[studentSel.selectedIndex];
                var cls = opt ? (opt.dataset.class || '') : '';
                if (!cls) return;
                if (typeSel.value === 'Mensualite') {
                    var fee = window.classFees[cls] || 0;
                    if (fee > 0) amountInp.value = fee;
                } else if (typeSel.value === 'Examen') {
                    var examFee = window.classExamFees[cls] || 0;
                    if (examFee > 0) amountInp.value = examFee;
                }
            }

            if (studentSel) studentSel.addEventListener('change', autoFillAmount);
            if (typeSel) typeSel.addEventListener('change', function() {
                autoFillAmount();
                updateLabelOptions();
            });

            updateLabelOptions();
        });
    </script>
    <section class="panel">
        <h2>Liste des recettes</h2>
        <?= filter_bar('payments', $filtered) ?>
        <?= full_table('payments', $filtered, ['date' => 'Date', 'piece_no' => 'Piece', 'payer_name' => 'Nom', 'class_name' => 'Classe', 'paid_month' => 'Mois', 'type' => 'Type', 'amount' => 'Montant']) ?>
    </section>
    <?php
}

function receipt_types(array $store): array
{
    $types = array_merge(SYSTEM_RECEIPT_TYPES, $store['settings']['receipt_types'] ?? []);
    foreach ($store['payments'] as $payment) {
        $type = trim((string)($payment['type'] ?? ''));
        if ($type !== '') {
            $types[] = $type;
        }
    }
    $types = array_values(array_unique($types));
    sort($types, SORT_NATURAL | SORT_FLAG_CASE);
    return $types;
}

function receipt_labels(array $store): array
{
    $labels = $store['settings']['receipt_labels'] ?? [];
    $labels = array_filter(array_map('trim', $labels), fn(string $label): bool => $label !== '');
    $labels = array_values(array_unique($labels));
    sort($labels, SORT_NATURAL | SORT_FLAG_CASE);
    return $labels;
}

function expense_labels(array $store): array
{
    $labels = $store['settings']['expense_labels'] ?? [];
    $labels = array_filter(array_map('trim', $labels), fn(string $label): bool => $label !== '');
    $labels = array_values(array_unique($labels));
    sort($labels, SORT_NATURAL | SORT_FLAG_CASE);
    return $labels;
}

function class_monthly_fee(array $store, string $className): float
{
    foreach ($store['classes'] as $class) {
        if ((string)$class['name'] === $className) {
            return (float)($class['monthly_fee'] ?? 0);
        }
    }
    return 0.0;
}

function class_exam_type(array $store, string $className): string
{
    foreach ($store['classes'] as $class) {
        if ((string)$class['name'] === $className) {
            return (string)($class['exam_type'] ?? '');
        }
    }
    return '';
}

function class_exam_fee(array $store, string $className): float
{
    foreach ($store['classes'] as $class) {
        if ((string)$class['name'] === $className) {
            return (float)($class['exam_fee'] ?? 0);
        }
    }
    return 0.0;
}

function view_expenses(array $store): void
{
    $filtered = filter_rows_by_period($store['expenses']);
    $expenseLabels = expense_labels($store);
    ?>
    <header class="page-head"><div><h1>Depenses</h1><p>Saisie des sorties de caisse et categories.</p></div></header>
    <section class="panel">
        <h2>Nouvelle depense</h2>
        <form class="grid-form" method="post">
            <input type="hidden" name="action" value="add_expense">
            <label>Date <input type="date" name="date" value="<?= h(date('Y-m-d')) ?>" required></label>
            <label>Piece <input name="piece_no" placeholder="N°001"></label>
            <label>Categorie <input name="category" list="categories" value="Autres"></label>
            <label class="wide">Libelle
                <select name="description" id="expense-label">
                    <option value=""></option>
                    <?php foreach ($expenseLabels as $label): ?>
                        <option value="<?= h($label) ?>"><?= h($label) ?></option>
                    <?php endforeach; ?>
                </select>
            </label>
            <label>Montant <input type="number" name="amount" min="0" step="1" required></label>
            <button>Enregistrer</button>
        </form>
        <div class="inline-actions">
            <form class="inline-form" method="post">
                <input type="hidden" name="action" value="add_expense_label">
                <label>Ajouter un libelle <input name="expense_label" placeholder="Ex: Achat de craie"></label>
                <button>Ajouter</button>
            </form>
        </div>
        <datalist id="categories"><option>Salaires</option><option>Eau</option><option>Electricite</option><option>Internet</option><option>Fournitures</option><option>Transport</option><option>Autres</option></datalist>
    </section>
    <script>
    (function() {
        if (typeof TomSelect === 'undefined') return;
        var allExpenseLabels = <?= json_encode($expenseLabels, JSON_UNESCAPED_UNICODE) ?>;
        var categoryLabels = {
            'Salaires':     ['Salaire primaire', 'Salaire secondaire', 'Salaire directeur', 'Salaire gardien', 'Salaire prof appui'],
            'Eau':          ['Facture eau'],
            'Electricite':  ['Facture electricite'],
            'Internet':     ['Abonnement internet'],
            'Fournitures':  ['Achat fournitures scolaires', 'Achat materiel pedagogique'],
            'Transport':    ['Frais transport'],
        };

        document.addEventListener('DOMContentLoaded', function() {
            var expLabelTs = null;
            if (document.getElementById('expense-label')) {
                expLabelTs = new TomSelect('#expense-label', {
                    create: true,
                    persist: false,
                    placeholder: 'Saisir ou choisir un libellé',
                    allowEmptyOption: true,
                    createOnBlur: true,
                });
            }

            var catInp = document.querySelector('input[name="category"]');
            function updateExpenseLabels() {
                if (!expLabelTs || !catInp) return;
                var cat = catInp.value.trim();
                var labels = categoryLabels[cat] || allExpenseLabels;
                var current = expLabelTs.getValue();
                expLabelTs.clearOptions();
                labels.forEach(function(lbl) { expLabelTs.addOption({ value: lbl, text: lbl }); });
                expLabelTs.refreshOptions(false);
                if (current) expLabelTs.setValue(current, true);
            }

            if (catInp) {
                catInp.addEventListener('change', updateExpenseLabels);
                catInp.addEventListener('input',  updateExpenseLabels);
            }
            updateExpenseLabels();
        });
    })();
    </script>
    <section class="panel">
        <h2>Liste des depenses</h2>
        <?= filter_bar('expenses', $filtered) ?>
        <?= full_table('expenses', $filtered, ['date' => 'Date', 'piece_no' => 'Piece', 'category' => 'Categorie', 'description' => 'Libelle', 'amount' => 'Montant']) ?>
    </section>
    <?php
}

function filter_rows_by_period(array $rows): array
{
    $day = input_string('day');
    $month = input_int('filter_month');
    $year = input_int('filter_year');

    $filtered = array_filter($rows, function (array $row) use ($day, $month, $year): bool {
        $date = (string)($row['date'] ?? '');
        if ($day !== '') {
            return $date === $day;
        }
        if ($year > 0 && substr($date, 0, 4) !== (string)$year) {
            return false;
        }
        if ($month > 0 && substr($date, 5, 2) !== str_pad((string)$month, 2, '0', STR_PAD_LEFT)) {
            return false;
        }
        return true;
    });

    return array_values($filtered);
}

function filter_bar(string $action, array $rows): string
{
    $day = input_string('day');
    $month = input_int('filter_month');
    $year = input_int('filter_year');
    $total = total_amount($rows);
    $months = month_names();

    $html = '<div class="filter-bar">';
    $html .= '<form class="filter-form" method="get">';
    $html .= '<input type="hidden" name="action" value="' . h($action) . '">';
    $html .= '<label>Jour <input type="date" name="day" value="' . h($day) . '"></label>';
    $html .= '<label>Mois <select name="filter_month"><option value="0">Tous</option>';
    foreach ($months as $id => $name) {
        $html .= '<option value="' . $id . '"' . ($id === $month ? ' selected' : '') . '>' . h($name) . '</option>';
    }
    $html .= '</select></label>';
    $html .= '<label>Annee <input type="number" name="filter_year" value="' . h($year ?: '') . '" placeholder="' . h(date('Y')) . '"></label>';
    $html .= '<button>Filtrer</button>';
    $html .= '<a class="reset-link" href="?action=' . h($action) . '">Reinitialiser</a>';
    $html .= '</form>';
    $html .= '<div class="filter-total"><span>Total filtre</span><strong>' . h(money($total)) . '</strong></div>';
    $html .= '</div>';
    return $html;
}

function view_students(array $store): void
{
    $filtered = filter_students_by_criteria($store['students']);
    ?>
    <header class="page-head"><div><h1>Eleves</h1><p>Les homonymes sont distingues par leur matricule.</p></div></header>
    <section class="panel">
        <h2>Nouvel eleve</h2>
        <form class="grid-form" method="post">
            <input type="hidden" name="action" value="add_student">
            <label>Matricule <input name="matricule" placeholder="automatique si vide"></label>
            <label class="wide">Nom complet <input name="full_name" required></label>
            <label>Classe <select name="class_id"><?php foreach ($store['classes'] as $class): ?><option value="<?= h($class['id']) ?>"><?= h($class['name']) ?></option><?php endforeach; ?></select></label>
            <label>Annee scolaire <input name="school_year" value="<?= h(date('Y') . '-' . ((int)date('Y') + 1)) ?>"></label>
            <label>Statut <select name="status"><option>actif</option><option>parti</option><option>suspendu</option></select></label>
            <button>Enregistrer</button>
        </form>
    </section>
    <section class="panel">
        <h2>Liste des eleves</h2>
        <?= student_filter_bar($store) ?>
        <?= students_table($filtered) ?>
    </section>
    <?php
}

function filter_students_by_criteria(array $students): array
{
    $class = input_string('filter_class');
    $year = input_string('filter_year');
    $status = input_string('filter_status');

    $filtered = array_filter($students, function (array $row) use ($class, $year, $status): bool {
        if ($class !== '' && ($row['class_name'] ?? '') !== $class) return false;
        if ($year !== '' && ($row['school_year'] ?? '') !== $year) return false;
        if ($status !== '' && ($row['status'] ?? '') !== $status) return false;
        return true;
    });

    return array_values($filtered);
}

function student_filter_bar(array $store): string
{
    $class = input_string('filter_class');
    $year = input_string('filter_year');
    $status = input_string('filter_status');

    $html = '<div class="filter-bar">';
    $html .= '<form class="filter-form" method="get">';
    $html .= '<input type="hidden" name="action" value="students">';
    
    $html .= '<label>Classe <select name="filter_class"><option value="">Toutes</option>';
    foreach ($store['classes'] as $c) {
        $selected = ($c['name'] === $class) ? ' selected' : '';
        $html .= '<option value="' . h($c['name']) . '"' . $selected . '>' . h($c['name']) . '</option>';
    }
    $html .= '</select></label>';
    
    $html .= '<label>Annee <input type="text" name="filter_year" value="' . h($year) . '" placeholder="Ex: ' . h(date('Y') . '-' . ((int)date('Y') + 1)) . '"></label>';
    
    $html .= '<label>Statut <select name="filter_status"><option value="">Tous</option>';
    foreach (['actif', 'parti', 'suspendu'] as $s) {
        $selected = ($s === $status) ? ' selected' : '';
        $html .= '<option value="' . h($s) . '"' . $selected . '>' . h($s) . '</option>';
    }
    $html .= '</select></label>';
    
    $html .= '<button>Filtrer</button>';
    $html .= '<a class="reset-link" href="?action=students">Reinitialiser</a>';
    $html .= '</form>';
    $html .= '</div>';
    
    return $html;
}

function students_table(array $rows): string
{
    usort($rows, fn(array $a, array $b): int => strcmp((string)($a['full_name'] ?? ''), (string)($b['full_name'] ?? '')));
    $html  = '<div class="table-wrap"><table><thead><tr>';
    $html .= '<th>Matricule</th><th>Nom</th><th>Classe</th><th>Annee</th><th>Statut</th><th></th>';
    $html .= '</tr></thead><tbody>';
    foreach ($rows as $row) {
        $html .= '<tr>';
        $html .= '<td>' . h((string)($row['matricule'] ?? '')) . '</td>';
        $html .= '<td><a href="?action=student_fiche&id=' . (int)$row['id'] . '" style="font-weight:600;color:var(--accent, #0f766e)">' . h((string)($row['full_name'] ?? '')) . '</a></td>';
        $html .= '<td>' . h((string)($row['class_name'] ?? '')) . '</td>';
        $html .= '<td>' . h((string)($row['school_year'] ?? '')) . '</td>';
        $html .= '<td>' . h((string)($row['status'] ?? '')) . '</td>';
        $html .= '<td><form method="post" onsubmit="return confirm(\'Supprimer cet élève ?\')"><input type="hidden" name="action" value="delete"><input type="hidden" name="bucket" value="students"><input type="hidden" name="id" value="' . (int)$row['id'] . '"><button class="icon danger" title="Supprimer">×</button></form></td>';
        $html .= '</tr>';
    }
    if (!$rows) {
        $html .= '<tr><td colspan="6">Aucun élève</td></tr>';
    }
    return $html . '</tbody></table></div>';
}

function payment_school_year(array $payment): string
{
    $monthsFirstHalf = ['Janvier', 'Fevrier', 'Mars', 'Avril', 'Mai', 'Juin'];
    if ((string)($payment['type'] ?? '') === 'Mensualite') {
        $yr  = (int)($payment['year'] ?? (int)date('Y'));
        $mon = (string)($payment['paid_month'] ?? '');
        return in_array($mon, $monthsFirstHalf, true)
            ? ($yr - 1) . '-' . $yr
            : $yr . '-' . ($yr + 1);
    }
    $date = (string)($payment['date'] ?? '');
    if (!preg_match('/^(\d{4})-(\d{2})/', $date, $dm)) {
        $y = (int)date('Y');
        return $y . '-' . ($y + 1);
    }
    $y  = (int)$dm[1];
    $mo = (int)$dm[2];
    return $mo >= 9 ? $y . '-' . ($y + 1) : ($y - 1) . '-' . $y;
}

function view_student_fiche(array $store): void
{
    $sid = input_int('id');
    $student = null;
    foreach ($store['students'] as $s) {
        if ((int)$s['id'] === $sid) { $student = $s; break; }
    }
    if ($student === null) { redirect_to('?action=students'); }

    $payments = array_values(array_filter($store['payments'], fn(array $p): bool => (int)$p['student_id'] === $sid));

    $byYear = [];
    foreach ($payments as $payment) {
        $byYear[payment_school_year($payment)][] = $payment;
    }
    krsort($byYear);

    $monthlyFee  = class_monthly_fee($store, (string)$student['class_name']);
    $examType    = class_exam_type($store, (string)$student['class_name']);
    $examLabel   = $examType !== '' ? 'Frais ' . $examType : 'Frais examen';
    $todayYear   = (int)date('Y');
    $todayMonth  = (int)date('n');
    $monthNums   = ['Novembre'=>11,'Decembre'=>12,'Janvier'=>1,'Fevrier'=>2,'Mars'=>3,'Avril'=>4,'Mai'=>5,'Juin'=>6];
    $monthLabels = ['Novembre'=>'Nov','Decembre'=>'Déc','Janvier'=>'Jan','Fevrier'=>'Fév','Mars'=>'Mar','Avril'=>'Avr','Mai'=>'Mai','Juin'=>'Jun'];

    ?>
    <header class="page-head">
        <div>
            <h1><?= h((string)$student['full_name']) ?></h1>
            <p>Classe : <strong><?= h((string)$student['class_name']) ?></strong> &nbsp;|&nbsp; Matricule : <?= h((string)$student['matricule']) ?> &nbsp;|&nbsp; Statut : <?= h((string)($student['status'] ?? '')) ?></p>
        </div>
        <a href="?action=students" style="align-self:center;padding:8px 16px;border:1px solid #d8dee8;border-radius:6px;font-size:13px;text-decoration:none;color:#18212f">← Retour élèves</a>
    </header>

    <?php if (empty($byYear)): ?>
        <section class="panel"><p style="color:var(--muted)">Aucun paiement enregistré pour cet élève.</p></section>
    <?php endif; ?>

    <?php foreach ($byYear as $schoolYear => $yearPayments):
        preg_match('/^(\d{4})-(\d{4})$/', $schoolYear, $ym);
        $y1 = (int)($ym[1] ?? $todayYear);
        $y2 = (int)($ym[2] ?? $todayYear + 1);
        $monthYears = ['Novembre'=>$y1,'Decembre'=>$y1,'Janvier'=>$y2,'Fevrier'=>$y2,'Mars'=>$y2,'Avril'=>$y2,'Mai'=>$y2,'Juin'=>$y2];

        $fixed = ['inscription'=>0,'uniforme'=>0,'photocopie'=>0,'bibliotheque'=>0,'assurance'=>0,'examen'=>0];
        $mensualites = [];
        $autresTotal = 0;

        foreach ($yearPayments as $p) {
            $amt = (float)$p['amount'];
            match ((string)$p['type']) {
                'Inscription'  => $fixed['inscription']  += $amt,
                'Uniforme'     => $fixed['uniforme']     += $amt,
                'Photocopie'   => $fixed['photocopie']   += $amt,
                'Bibliotheque' => $fixed['bibliotheque'] += $amt,
                'Assurance'    => $fixed['assurance']    += $amt,
                'Examen'       => $fixed['examen']       += $amt,
                'Mensualite'   => $mensualites[(string)$p['paid_month']] = ((float)($mensualites[(string)$p['paid_month']] ?? 0)) + $amt,
                default        => $autresTotal += $amt,
            };
        }

        $totalFixed = array_sum($fixed) + $autresTotal;
        $totalMens  = array_sum($mensualites);
        $totalPaid  = $totalFixed + $totalMens;
    ?>
    <section class="panel">
        <h2>Année scolaire <?= h($schoolYear) ?></h2>

        <h3 style="font-size:13px;color:var(--muted);margin:12px 0 6px">Frais fixes</h3>
        <div class="table-wrap"><table>
            <thead><tr>
                <th>Inscription</th><th>Uniforme</th><th>Photocopie</th>
                <th>Bibliothèque</th><th>Assurance</th><th><?= h($examLabel) ?></th>
                <th>Sous-total</th>
            </tr></thead>
            <tbody><tr>
                <?php foreach (['inscription','uniforme','photocopie','bibliotheque','assurance','examen'] as $key): ?>
                    <td><?= $fixed[$key] > 0 ? h(money($fixed[$key])) : '<span style="color:#aaa">—</span>' ?></td>
                <?php endforeach; ?>
                <td><strong><?= h(money($totalFixed)) ?></strong></td>
            </tr></tbody>
        </table></div>

        <h3 style="font-size:13px;color:var(--muted);margin:16px 0 6px">
            Mensualités<?= $monthlyFee > 0 ? ' <small style="font-weight:400">(attendu : ' . h(money($monthlyFee)) . ' / mois)</small>' : '' ?>
        </h3>
        <div class="table-wrap"><table>
            <thead><tr>
                <?php foreach ($monthLabels as $label): ?><th><?= h($label) ?></th><?php endforeach; ?>
                <th>Sous-total</th>
            </tr></thead>
            <tbody><tr>
                <?php foreach ($monthNums as $mon => $num):
                    $paid       = (float)($mensualites[$mon] ?? 0);
                    $monYear    = $monthYears[$mon];
                    $isPast     = ($monYear < $todayYear) || ($monYear === $todayYear && $num <= $todayMonth);

                    if ($paid > 0):
                        $partial = $monthlyFee > 0 && $paid < $monthlyFee;
                        $style   = $partial ? 'background:#fff3cd' : '';
                        $title   = $partial ? ' title="Paiement partiel"' : '';
                        echo '<td style="' . $style . '"' . $title . '>' . h(money($paid)) . '</td>';
                    elseif ($isPast && $monthlyFee > 0):
                        echo '<td style="background:#f8d7da;color:#842029" title="Non payé">—</td>';
                    else:
                        echo '<td style="color:#aaa">—</td>';
                    endif;
                endforeach; ?>
                <td><strong><?= h(money($totalMens)) ?></strong></td>
            </tr></tbody>
        </table></div>

        <div style="margin-top:14px;padding-top:12px;border-top:1px solid #e8edf3;display:flex;justify-content:flex-end;gap:24px;font-size:14px">
            <span>Mensualités : <strong><?= h(money($totalMens)) ?></strong></span>
            <span>Frais fixes : <strong><?= h(money($totalFixed)) ?></strong></span>
            <span style="font-size:15px">Total payé : <strong><?= h(money($totalPaid)) ?></strong></span>
        </div>
    </section>
    <?php endforeach; ?>
    <?php
}

function view_classes(array $store): void
{
    ?>
    <header class="page-head"><div><h1>Classes</h1><p>Parametrage des classes et mensualites attendues.</p></div></header>
    <section class="panel">
        <h2>Nouvelle classe</h2>
        <form class="grid-form compact" method="post">
            <input type="hidden" name="action" value="add_class">
            <label>Nom <input name="name" required></label>
            <label>Mensualite <input type="number" name="monthly_fee" min="0" step="1"></label>
            <label>Type examen
                <select name="exam_type">
                    <option value="">— Aucun —</option>
                    <option value="CFEE">CFEE</option>
                    <option value="BFEM">BFEM</option>
                    <option value="BAC">BAC</option>
                </select>
            </label>
            <label>Frais examen <input type="number" name="exam_fee" min="0" step="1" placeholder="0"></label>
            <button>Enregistrer</button>
        </form>
    </section>
    <section class="panel">
        <h2>Liste des classes</h2>
        <?= full_table('classes', $store['classes'], ['name' => 'Classe', 'monthly_fee' => 'Mensualite', 'exam_type' => 'Type examen', 'exam_fee' => 'Frais examen']) ?>
    </section>
    <?php
}

function view_reports(array $store): void
{
    $year = input_int('year', (int)date('Y'));
    $month = input_int('month', (int)date('n'));
    ?>
    <header class="page-head"><div><h1>Exports Excel</h1><p>Journaux mensuels, bilans annuels et bilans par classe.</p></div></header>
    <section class="export-grid">
        <form class="panel" method="get">
            <input type="hidden" name="action" value="export_month">
            <h2>Journal mensuel</h2>
            <label>Mois <select name="month"><?php foreach (month_names() as $id => $name): ?><option value="<?= $id ?>" <?= $id === $month ? 'selected' : '' ?>><?= h($name) ?></option><?php endforeach; ?></select></label>
            <label>Annee <input type="number" name="year" value="<?= h($year) ?>"></label>
            <button>Telecharger le journal</button>
        </form>
        <form class="panel" method="get">
            <input type="hidden" name="action" value="export_year">
            <h2>Bilan annuel</h2>
            <label>Annee <input type="number" name="year" value="<?= h($year) ?>"></label>
            <button>Telecharger le bilan</button>
        </form>
        <form class="panel" method="get">
            <input type="hidden" name="action" value="export_class">
            <h2>Bilan par classe</h2>
            <label>Classe <select name="class"><?php foreach ($store['classes'] as $class): ?><option><?= h($class['name']) ?></option><?php endforeach; ?></select></label>
            <label>Annee <input type="number" name="year" value="<?= h($year) ?>"></label>
            <button>Telecharger la classe</button>
        </form>
        <form class="panel" method="get">
            <input type="hidden" name="action" value="export_fiche">
            <h2>Fiche de paiement</h2>
            <label>Classe <select name="class"><?php foreach ($store['classes'] as $class): ?><option><?= h($class['name']) ?></option><?php endforeach; ?></select></label>
            <label>Année scolaire <input name="school_year" placeholder="ex: 2024-2025" value="<?= h(($year - 1) . '-' . $year) ?>"></label>
            <button>Telecharger la fiche</button>
        </form>
    </section>
    <?php
}

function view_settings(array $store): void
{
    $s = $store['settings'];
    ?>
    <header class="page-head"><div><h1>Etablissement</h1><p>Informations affichees sur les exports.</p></div></header>
    <section class="panel">
        <form class="grid-form" method="post">
            <input type="hidden" name="action" value="save_settings">
            <label>Nom <input name="school_name" value="<?= h($s['school_name']) ?>"></label>
            <label>Adresse <input name="address" value="<?= h($s['address']) ?>"></label>
            <label>Telephone <input name="phone" value="<?= h($s['phone']) ?>"></label>
            <label>Devise <input name="currency" value="<?= h($s['currency']) ?>"></label>
            <label>Solde initial <input type="number" name="opening_balance" value="<?= h($s['opening_balance']) ?>"></label>
            <button>Enregistrer</button>
        </form>
    </section>
    <?php
}

function view_users(): void
{
    $auth    = load_auth();
    $me      = current_user();
    $isAdmin = current_role() === 'admin';
    $ok      = input_string('ok');
    $err     = input_string('err');
    ?>
    <header class="page-head"><div><h1>Utilisateurs</h1><p>Gestion des comptes et mots de passe.</p></div></header>

    <?php if ($ok === '1'): ?>
        <div style="background:#d1fae5;border:1px solid #6ee7b7;border-radius:8px;padding:12px 16px;margin-bottom:16px;font-weight:600;color:#065f46">Opération effectuée avec succès.</div>
    <?php endif; ?>
    <?php if ($err !== '' && $err !== 'csrf'): ?>
        <div style="background:#fef2f2;border:1px solid #fca5a5;border-radius:8px;padding:12px 16px;margin-bottom:16px;color:#b42318"><?= h(urldecode($err)) ?></div>
    <?php endif; ?>

    <?php if ($isAdmin): ?>
    <section class="panel">
        <h2>Ajouter un utilisateur</h2>
        <form class="grid-form compact" method="post">
            <input type="hidden" name="action" value="add_user">
            <input type="hidden" name="csrf_token" value="<?= h(csrf_token()) ?>">
            <label>Nom d'utilisateur <input name="username" required autocomplete="off"></label>
            <label>Mot de passe <input type="password" name="password" required autocomplete="new-password" placeholder="8 caractères min."></label>
            <label>Rôle
                <select name="role">
                    <option value="user">Utilisateur</option>
                    <option value="admin">Administrateur</option>
                </select>
            </label>
            <button>Ajouter</button>
        </form>
    </section>
    <section class="panel">
        <h2>Liste des utilisateurs</h2>
        <div class="table-wrap"><table><thead><tr><th>Nom</th><th>Rôle</th><th></th></tr></thead><tbody>
        <?php foreach ($auth['users'] as $u): ?>
            <tr>
                <td><?= h((string)$u['username']) ?><?= $u['username'] === $me['username'] ? ' <small style="color:var(--muted)">(vous)</small>' : '' ?></td>
                <td><?= h((string)$u['role']) ?></td>
                <td>
                <?php if ($u['username'] !== $me['username']): ?>
                    <form method="post" onsubmit="return confirm('Supprimer <?= h((string)$u['username']) ?> ?')">
                        <input type="hidden" name="action" value="delete_user">
                        <input type="hidden" name="csrf_token" value="<?= h(csrf_token()) ?>">
                        <input type="hidden" name="username" value="<?= h((string)$u['username']) ?>">
                        <button class="icon danger" title="Supprimer">×</button>
                    </form>
                <?php endif; ?>
                </td>
            </tr>
        <?php endforeach; ?>
        </tbody></table></div>
    </section>
    <?php endif; ?>

    <section class="panel">
        <h2>Changer mon mot de passe</h2>
        <form class="grid-form compact" method="post">
            <input type="hidden" name="action" value="change_password">
            <input type="hidden" name="csrf_token" value="<?= h(csrf_token()) ?>">
            <label>Mot de passe actuel <input type="password" name="old_password" required autocomplete="current-password"></label>
            <label>Nouveau mot de passe <input type="password" name="new_password" required autocomplete="new-password" placeholder="8 caractères min."></label>
            <button>Modifier</button>
        </form>
    </section>
    <?php
}

function full_table(string $bucket, array $rows, array $columns): string
{
    usort($rows, fn(array $a, array $b): int => strcmp((string)($b['date'] ?? $b['id']), (string)($a['date'] ?? $a['id'])));
    $html = '<div class="table-wrap"><table><thead><tr>';
    foreach ($columns as $label) $html .= '<th>' . h($label) . '</th>';
    $html .= '<th></th></tr></thead><tbody>';
    foreach ($rows as $row) {
        $html .= '<tr>';
        foreach ($columns as $key => $label) {
            $value = $key === 'amount' || $key === 'monthly_fee' ? money($row[$key] ?? 0) : ($row[$key] ?? '');
            $html .= '<td>' . h($value) . '</td>';
        }
        $html .= '<td><form method="post" onsubmit="return confirm(\'Supprimer cette ligne ?\')"><input type="hidden" name="action" value="delete"><input type="hidden" name="bucket" value="' . h($bucket) . '"><input type="hidden" name="id" value="' . h($row['id']) . '"><button class="icon danger" title="Supprimer">×</button></form></td>';
        $html .= '</tr>';
    }
    if (!$rows) $html .= '<tr><td colspan="' . (count($columns) + 1) . '">Aucune donnee</td></tr>';
    return $html . '</tbody></table></div>';
}

function export_month(array $store): never
{
    require_once __DIR__ . '/../vendor/autoload.php';

    $year      = input_int('year', (int)date('Y'));
    $month     = input_int('month', (int)date('n'));
    $monthName = month_names()[$month];
    $summary   = monthly_summary($store, $year, $month);
    $s         = $store['settings'];

    $reader      = \PhpOffice\PhpSpreadsheet\IOFactory::createReader('Xlsx');
    $spreadsheet = $reader->load(TEMPLATE_FILE);
    $sheet       = $spreadsheet->getActiveSheet();

    // Mettre à jour l'entête avec les données du mois
    $sheet->getCell('A1')->setValue('Journal de caisse du mois de ' . $monthName . '  ' . $year);
    $sheet->getCell('D2')->setValue((float)$summary['opening']);
    $sheet->getCell('F2')->setValue('Ecole: ' . $s['school_name']);
    $sheet->getCell('F3')->setValue('Adresse: ' . $s['address']);
    $sheet->getCell('F4')->setValue('Tel : ' . $s['phone']);

    $receipts = $summary['receipts'];
    $expenses = $summary['expenses'];
    $dataRows = max(count($receipts), count($expenses), 1);
    $lastDataRow = 8 + $dataRows;

    // Remplir uniquement les lignes nécessaires (recettes cols A-E, dépenses cols F-I)
    for ($i = 0; $i < $dataRows; $i++) {
        $r       = 9 + $i;
        $payment = $receipts[$i] ?? null;
        $expense = $expenses[$i] ?? null;

        if ($payment !== null) {
            $sheet->getCell('A' . $r)->setValue(\PhpOffice\PhpSpreadsheet\Shared\Date::PHPToExcel((int)strtotime((string)$payment['date'])));
            $sheet->getCell('B' . $r)->setValue((string)$payment['piece_no']);
            $sheet->getCell('C' . $r)->setValue((string)($payment['description'] ?: trim($payment['payer_name'] . ' ' . $payment['paid_month'] . ' ' . $payment['class_name'])));
            $sheet->getCell('E' . $r)->setValue((float)$payment['amount']);
        } else {
            foreach (['A', 'B', 'C', 'E'] as $col) {
                $sheet->getCell($col . $r)->setValue('');
            }
        }

        if ($expense !== null) {
            $sheet->getCell('F' . $r)->setValue(\PhpOffice\PhpSpreadsheet\Shared\Date::PHPToExcel((int)strtotime((string)$expense['date'])));
            $sheet->getCell('G' . $r)->setValue((string)$expense['piece_no']);
            $sheet->getCell('H' . $r)->setValue((string)$expense['description']);
            $sheet->getCell('I' . $r)->setValue((float)$expense['amount']);
        } else {
            foreach (['F', 'G', 'H', 'I'] as $col) {
                $sheet->getCell($col . $r)->setValue('');
            }
        }
    }

    // Supprimer les lignes vides en excès (de lastDataRow+1 à 123)
    $excessCount = 123 - $lastDataRow;
    if ($excessCount > 0) {
        $sheet->removeRow($lastDataRow + 1, $excessCount);
    }

    // Recalculer les numéros de lignes après suppression
    $totalRowNum  = $lastDataRow + 1;
    $attestRowNum = $lastDataRow + 3;
    $montantRowNum = $lastDataRow + 4;

    // Mettre à jour les formules de totaux
    $sheet->getCell('E' . $totalRowNum)->setValue('=SUM(E9:E' . $lastDataRow . ')');
    $sheet->getCell('I' . $totalRowNum)->setValue('=SUM(I9:I' . $lastDataRow . ')');

    // Mettre à jour les références dans l'entête résumé
    $sheet->getCell('C3')->setValue('=E' . $totalRowNum);
    $sheet->getCell('C4')->setValue('=I' . $totalRowNum);

    // Mettre à jour le pied de page
    $sheet->getCell('B' . $attestRowNum)->setValue(
        'J\'atteste sur l\'honneur l\'exactitude des informations portées ci-dessus                 ' . date('d/m/Y')
    );
    $sheet->getCell('B' . $montantRowNum)->setValue(
        'le présent Journal de caisse a été arrêté à la Somme de ' . money((int)$summary['closing']) . ' ' . $s['currency'] . '  en lettre ' . amount_to_french((int)$summary['closing']) . ' francs'
    );

    $writer = \PhpOffice\PhpSpreadsheet\IOFactory::createWriter($spreadsheet, 'Xlsx');
    $tmp    = tempnam(sys_get_temp_dir(), 'export_tpl_');
    $writer->save($tmp);

    download_file($tmp, 'journal-' . $year . '-' . str_pad((string)$month, 2, '0', STR_PAD_LEFT) . '.xlsx');
}

function export_year(array $store): never
{
    $year = input_int('year', (int)date('Y'));
    $tpl  = $store['settings']['export_templates']['year'];
    $cols = array_values(array_filter($tpl['columns'], fn(array $c): bool => (int)$c['active'] === 1));
    $nC   = count($cols);

    $title     = str_replace('{{year}}', (string)$year, $tpl['title']);
    $headerRow = array_map(fn(array $c): array => ['value' => $c['header'], 'style' => 2], $cols);
    $widths    = [];
    foreach ($cols as $i => $col) $widths[$i + 1] = (float)($col['width'] ?? 16);

    $rows   = [[['value' => $title, 'style' => 1]], [], $headerRow];
    $totals = ['receipts' => 0.0, 'expenses' => 0.0];

    foreach (month_names() as $id => $name) {
        $summary = monthly_summary($store, $year, $id);
        $totals['receipts'] += $summary['receipt_total'];
        $totals['expenses'] += $summary['expense_total'];
        $dataRow = [];
        foreach ($cols as $col) $dataRow[] = get_year_field($summary, $name, $col['field']);
        $rows[] = $dataRow;
    }

    $annualClosing = (float)(balance_before_month($store, $year, 1) + $totals['receipts'] - $totals['expenses']);
    $totalRow = [];
    foreach ($cols as $col) {
        $totalRow[] = match ($col['field']) {
            'month'    => ['value' => 'TOTAL', 'style' => 4],
            'receipts' => (float)$totals['receipts'],
            'expenses' => (float)$totals['expenses'],
            'closing'  => $annualClosing,
            default    => '',
        };
    }
    $rows[] = $totalRow;

    $lastCol = $nC > 0 ? xlsx_col($nC) : 'A';
    $file = create_xlsx('Bilan ' . $year, $rows, ['A1:' . $lastCol . '1'], $widths);
    download_file($file, 'bilan-annuel-' . $year . '.xlsx');
}

function export_class(array $store): never
{
    $year  = input_int('year', (int)date('Y'));
    $class = input_string('class');
    $tpl   = $store['settings']['export_templates']['class'];
    $cols  = array_values(array_filter($tpl['columns'], fn(array $c): bool => (int)$c['active'] === 1));
    $nC    = count($cols);

    $title     = str_replace(['{{class}}', '{{year}}'], [$class, (string)$year], $tpl['title']);
    $headerRow = array_map(fn(array $c): array => ['value' => $c['header'], 'style' => 2], $cols);
    $widths    = [];
    foreach ($cols as $i => $col) $widths[$i + 1] = (float)($col['width'] ?? 14);

    $rows  = [[['value' => $title, 'style' => 1]], [], $headerRow];
    $total = 0.0;

    foreach ($store['payments'] as $payment) {
        if (($payment['class_name'] ?? '') === $class && (int)substr((string)$payment['date'], 0, 4) === $year) {
            $dataRow = [];
            foreach ($cols as $col) $dataRow[] = get_class_payment_field($payment, $col['field']);
            $rows[] = $dataRow;
            $total += (float)$payment['amount'];
        }
    }

    $totalRow = [];
    foreach ($cols as $col) {
        $totalRow[] = match ($col['field']) {
            'date'   => ['value' => 'TOTAL', 'style' => 4],
            'amount' => (float)$total,
            default  => '',
        };
    }
    $rows[] = $totalRow;

    $lastCol = $nC > 0 ? xlsx_col($nC) : 'A';
    $file = create_xlsx('Classe ' . $class, $rows, ['A1:' . $lastCol . '1'], $widths);
    download_file($file, 'bilan-classe-' . preg_replace('/[^A-Za-z0-9_-]+/', '-', $class) . '-' . $year . '.xlsx');
}

function export_fiche(array $store): never
{
    require_once __DIR__ . '/../vendor/autoload.php';

    $class      = input_string('class');
    $schoolYear = input_string('school_year');

    if ($class === '' || !preg_match('/^(\d{4})-(\d{4})$/', $schoolYear, $m)) {
        redirect_to('?action=reports');
    }

    $year1 = (int)$m[1];
    $year2 = (int)$m[2];

    // mois => colonne Excel + année calendaire + numéro de mois
    $monthMap = [
        'Novembre' => ['col' => 'K', 'year' => $year1, 'n' => 11],
        'Decembre' => ['col' => 'L', 'year' => $year1, 'n' => 12],
        'Janvier'  => ['col' => 'M', 'year' => $year2, 'n' =>  1],
        'Fevrier'  => ['col' => 'N', 'year' => $year2, 'n' =>  2],
        'Mars'     => ['col' => 'O', 'year' => $year2, 'n' =>  3],
        'Avril'    => ['col' => 'P', 'year' => $year2, 'n' =>  4],
        'Mai'      => ['col' => 'Q', 'year' => $year2, 'n' =>  5],
        'Juin'     => ['col' => 'R', 'year' => $year2, 'n' =>  6],
    ];

    $students = array_values(array_filter($store['students'], fn(array $s): bool => $s['class_name'] === $class));
    usort($students, fn(array $a, array $b): int => strcmp((string)$a['full_name'], (string)$b['full_name']));

    $byStudent = [];
    foreach ($store['payments'] as $payment) {
        $sid = (int)$payment['student_id'];
        $type = (string)($payment['type'] ?? '');
        $mon  = (string)($payment['paid_month'] ?? '');
        $yr   = (int)($payment['year'] ?? 0);
        $amt  = (float)$payment['amount'];

        if ($type === 'Mensualite' && isset($monthMap[$mon]) && $monthMap[$mon]['year'] === $yr) {
            $byStudent[$sid]['mensualite'][$mon] = ($byStudent[$sid]['mensualite'][$mon] ?? 0) + $amt;
        } elseif ($type === 'Inscription') {
            $byStudent[$sid]['inscription'] = ($byStudent[$sid]['inscription'] ?? 0) + $amt;
        } elseif ($type === 'Uniforme') {
            $byStudent[$sid]['uniforme'] = ($byStudent[$sid]['uniforme'] ?? 0) + $amt;
        } elseif ($type === 'Photocopie') {
            $byStudent[$sid]['photocopie'] = ($byStudent[$sid]['photocopie'] ?? 0) + $amt;
        } elseif ($type === 'Bibliotheque') {
            $byStudent[$sid]['bibliotheque'] = ($byStudent[$sid]['bibliotheque'] ?? 0) + $amt;
        } elseif ($type === 'Assurance') {
            $byStudent[$sid]['assurance'] = ($byStudent[$sid]['assurance'] ?? 0) + $amt;
        } elseif ($type === 'Examen') {
            $byStudent[$sid]['examen'] = ($byStudent[$sid]['examen'] ?? 0) + $amt;
        }
    }

    $monthlyFee = class_monthly_fee($store, $class);
    $examType   = class_exam_type($store, $class);
    $examHeader = $examType !== '' ? 'Frais ' . $examType : 'Frais Examen';
    $todayYear  = (int)date('Y');
    $todayMonth = (int)date('n');

    $reader      = \PhpOffice\PhpSpreadsheet\IOFactory::createReader('Xlsx');
    $spreadsheet = $reader->load(FICHE_FILE);
    $sheet       = $spreadsheet->getActiveSheet();

    $s = $store['settings'];
    $sheet->getCell('A2')->setValue($s['school_name']);
    $sheet->getCell('K1')->setValue('Année scolaire ' . $schoolYear);
    $sheet->getCell('A5')->setValue('Classe : ' . $class);
    $sheet->getCell('H8')->setValue($examHeader);

    $allCols = ['A','B','C','D','E','F','G','H','I','J','K','L','M','N','O','P','Q','R','S'];

    // Vider les 37 lignes de données et supprimer toutes les couleurs du template
    for ($r = 10; $r <= 46; $r++) {
        foreach ($allCols as $col) {
            $sheet->getCell($col . $r)->setValue('');
            $sheet->getStyle($col . $r)->getFill()
                ->setFillType(\PhpOffice\PhpSpreadsheet\Style\Fill::FILL_NONE);
        }
    }

    $maxRows    = 37;
    $nbStudents = min(count($students), $maxRows);

    foreach (array_slice($students, 0, $maxRows) as $i => $student) {
        $r   = 10 + $i;
        $sid = (int)$student['id'];
        $data = $byStudent[$sid] ?? [];

        $parts  = explode(' ', trim((string)$student['full_name']));
        $nom    = count($parts) > 1 ? array_pop($parts) : '';
        $prenom = implode(' ', $parts);

        $sheet->getCell('A' . $r)->setValue($i + 1);
        $sheet->getCell('B' . $r)->setValue($prenom ?: $student['full_name']);
        $sheet->getCell('C' . $r)->setValue($nom);

        if (!empty($data['uniforme']))     { $sheet->getCell('D' . $r)->setValue($data['uniforme']); }
        if (!empty($data['photocopie']))   { $sheet->getCell('E' . $r)->setValue($data['photocopie']); }
        if (!empty($data['bibliotheque'])) { $sheet->getCell('F' . $r)->setValue($data['bibliotheque']); }
        if (!empty($data['assurance']))    { $sheet->getCell('G' . $r)->setValue($data['assurance']); }
        if (!empty($data['examen']))       { $sheet->getCell('H' . $r)->setValue($data['examen']); }
        if (!empty($data['inscription']))  { $sheet->getCell('I' . $r)->setValue($data['inscription']); }

        // Mensualités : valeur + couleur significative
        foreach ($monthMap as $mon => $info) {
            $paid = (float)($data['mensualite'][$mon] ?? 0);
            $monthPassed = ($info['year'] < $todayYear)
                        || ($info['year'] === $todayYear && $info['n'] <= $todayMonth);

            if ($paid > 0) {
                $sheet->getCell($info['col'] . $r)->setValue($paid);
                // Paiement partiel → orange clair
                if ($monthlyFee > 0 && $paid < $monthlyFee) {
                    $sheet->getStyle($info['col'] . $r)->getFill()
                        ->setFillType(\PhpOffice\PhpSpreadsheet\Style\Fill::FILL_SOLID)
                        ->getStartColor()->setARGB('FFFFEB9C');
                }
            } elseif ($monthPassed && $monthlyFee > 0) {
                // Mois passé, rien payé → rouge clair
                $sheet->getStyle($info['col'] . $r)->getFill()
                    ->setFillType(\PhpOffice\PhpSpreadsheet\Style\Fill::FILL_SOLID)
                    ->getStartColor()->setARGB('FFFFC7CE');
            }
        }

        $sheet->getCell('S' . $r)->setValue('=SUM(K' . $r . ':R' . $r . ')');
    }

    // Supprimer les lignes vides excédentaires pour que le tableau soit dynamique
    $lastStudentRow = 9 + $nbStudents;
    $excessRows = 46 - $lastStudentRow;
    if ($excessRows > 0) {
        $sheet->removeRow($lastStudentRow + 1, $excessRows);
    }

    // Mettre à jour les formules de la ligne de totaux (maintenant juste après le dernier élève)
    $totalsRow = $lastStudentRow + 1;
    $firstRow  = $nbStudents > 0 ? 10 : $totalsRow;
    foreach (['D','E','F','G','H','I','J','K','L','M','N','O','P','Q','R','S'] as $col) {
        $formula = $nbStudents > 0
            ? '=SUM(' . $col . '10:' . $col . $lastStudentRow . ')'
            : '0';
        $sheet->getCell($col . $totalsRow)->setValue($formula);
    }

    $writer = \PhpOffice\PhpSpreadsheet\IOFactory::createWriter($spreadsheet, 'Xlsx');
    $tmp    = tempnam(sys_get_temp_dir(), 'fiche_');
    $writer->save($tmp);

    $slug = preg_replace('/[^A-Za-z0-9_-]+/', '-', $class);
    download_file($tmp, 'fiche-paiement-' . $slug . '-' . $schoolYear . '.xlsx');
}

// ── Helpers champs export ────────────────────────────────────────────────────

function get_receipt_field(?array $payment, string $field): mixed
{
    if ($payment === null) return '';
    if ($field === 'amount') return (float)$payment['amount'];
    if ($field === 'description') {
        return $payment['description'] ?: trim($payment['payer_name'] . ' ' . $payment['paid_month'] . ' ' . $payment['class_name']);
    }
    return $payment[$field] ?? '';
}

function get_expense_field(?array $expense, string $field): mixed
{
    if ($expense === null) return '';
    if ($field === 'amount') return (float)$expense['amount'];
    return $expense[$field] ?? '';
}

function get_year_field(array $summary, string $monthName, string $field): mixed
{
    return match ($field) {
        'month'    => $monthName,
        'opening'  => (float)$summary['opening'],
        'receipts' => (float)$summary['receipt_total'],
        'expenses' => (float)$summary['expense_total'],
        'closing'  => (float)$summary['closing'],
        default    => '',
    };
}

function get_class_payment_field(array $payment, string $field): mixed
{
    if ($field === 'amount') return (float)$payment['amount'];
    return $payment[$field] ?? '';
}

// ── Modèles d'export ─────────────────────────────────────────────────────────

function tpl_all_cols(array $stored, array $available): array
{
    $used = array_column($stored, 'field');
    foreach ($available as $field => $label) {
        if (!in_array($field, $used, true)) {
            $stored[] = ['field' => $field, 'header' => $label, 'width' => 14, 'active' => 0];
        }
    }
    return $stored;
}

function parse_columns(string $key): array
{
    $cols   = $_POST[$key] ?? [];
    $result = [];
    foreach ($cols as $col) {
        $field = trim((string)($col['field'] ?? ''));
        if ($field === '') continue;
        $result[] = [
            'field'  => $field,
            'header' => trim((string)($col['header'] ?? $field)),
            'width'  => max(4, (int)($col['width'] ?? 12)),
            'active' => isset($col['active']) ? 1 : 0,
        ];
    }
    return $result;
}

function save_template(array &$store): never
{
    $tpl = &$store['settings']['export_templates'];

    $tpl['month']['title']            = input_string('month_title');
    $tpl['month']['show_school_info'] = isset($_POST['month_show_school_info']) ? 1 : 0;
    $tpl['month']['show_summary']     = isset($_POST['month_show_summary']) ? 1 : 0;
    $tpl['month']['show_footer']      = isset($_POST['month_show_footer']) ? 1 : 0;
    $tpl['month']['receipt_columns']  = parse_columns('month_receipt_col');
    $tpl['month']['expense_columns']  = parse_columns('month_expense_col');

    $tpl['year']['title']   = input_string('year_title');
    $tpl['year']['columns'] = parse_columns('year_col');

    $tpl['class']['title']   = input_string('class_title');
    $tpl['class']['columns'] = parse_columns('class_col');

    save_store($store);
    redirect_to('?action=templates&ok=1');
}

function column_editor(string $prefix, array $cols): string
{
    $html  = '<div class="table-wrap"><table><thead><tr>';
    $html .= '<th>Ordre</th><th>Champ</th><th>En-tete Excel</th><th>Largeur</th><th>Visible</th>';
    $html .= '</tr></thead><tbody>';
    foreach ($cols as $i => $col) {
        $html .= '<tr>';
        $html .= '<td style="white-space:nowrap">'
               . '<button type="button" class="icon" onclick="moveRow(this,-1)" title="Monter">↑</button> '
               . '<button type="button" class="icon" onclick="moveRow(this,1)"  title="Descendre">↓</button>'
               . '</td>';
        $html .= '<td><small style="color:var(--muted)">' . h($col['field']) . '</small>'
               . '<input type="hidden" name="' . h($prefix) . '[' . $i . '][field]" value="' . h($col['field']) . '"></td>';
        $html .= '<td><input type="text" name="' . h($prefix) . '[' . $i . '][header]" value="' . h($col['header']) . '" style="min-width:130px"></td>';
        $html .= '<td><input type="number" name="' . h($prefix) . '[' . $i . '][width]" value="' . h((string)$col['width']) . '" min="4" max="100" style="width:5em;min-height:32px"></td>';
        $html .= '<td style="text-align:center"><input type="checkbox" name="' . h($prefix) . '[' . $i . '][active]" value="1"'
               . ((int)$col['active'] ? ' checked' : '') . ' style="width:18px;height:18px;min-height:0"></td>';
        $html .= '</tr>';
    }
    $html .= '</tbody></table></div>';
    return $html;
}

function view_templates(array $store): void
{
    $tpl = $store['settings']['export_templates'];

    $receiptsAvail = ['date' => 'Date', 'piece_no' => 'N° piece', 'payer_name' => 'Nom payeur', 'class_name' => 'Classe', 'paid_month' => 'Mois paye', 'type' => 'Type', 'description' => 'Libelle', 'amount' => 'Montant'];
    $expensesAvail = ['date' => 'Date', 'piece_no' => 'N° piece', 'category' => 'Categorie', 'description' => 'Libelle', 'amount' => 'Montant'];
    $yearAvail     = ['month' => 'Mois', 'opening' => 'Solde reporte', 'receipts' => 'Recettes', 'expenses' => 'Depenses', 'closing' => 'Solde final'];
    $classAvail    = ['date' => 'Date', 'piece_no' => 'N° piece', 'payer_name' => 'Nom', 'paid_month' => 'Mois paye', 'type' => 'Type', 'description' => 'Libelle', 'amount' => 'Montant'];

    $rcols = tpl_all_cols($tpl['month']['receipt_columns'], $receiptsAvail);
    $ecols = tpl_all_cols($tpl['month']['expense_columns'], $expensesAvail);
    $ycols = tpl_all_cols($tpl['year']['columns'],          $yearAvail);
    $ccols = tpl_all_cols($tpl['class']['columns'],         $classAvail);
    ?>
    <header class="page-head">
        <div>
            <h1>Modeles d'export</h1>
            <p>Personnalisez la mise en page de vos fichiers Excel.</p>
        </div>
    </header>
    <?php if (input_string('ok') === '1'): ?>
    <div style="background:#d1fae5;border:1px solid #6ee7b7;border-radius:8px;padding:12px 16px;margin-bottom:16px;font-weight:600;color:#065f46">
        Modeles enregistres avec succes.
    </div>
    <?php endif; ?>
    <form method="post">
        <input type="hidden" name="action" value="save_template">

        <section class="panel">
            <h2>Journal mensuel</h2>
            <p style="color:var(--muted);margin-bottom:14px;font-size:13px">Variables dans le titre : <code>{{month}}</code>, <code>{{year}}</code></p>
            <div class="grid-form" style="margin-bottom:16px">
                <label class="wide">Titre du document
                    <input name="month_title" value="<?= h($tpl['month']['title']) ?>">
                </label>
                <label style="display:flex;flex-direction:row;align-items:center;gap:8px;font-weight:600">
                    <input type="checkbox" name="month_show_school_info" value="1" <?= (int)$tpl['month']['show_school_info'] ? 'checked' : '' ?> style="width:16px;min-height:0">
                    Infos etablissement
                </label>
                <label style="display:flex;flex-direction:row;align-items:center;gap:8px;font-weight:600">
                    <input type="checkbox" name="month_show_summary" value="1" <?= (int)$tpl['month']['show_summary'] ? 'checked' : '' ?> style="width:16px;min-height:0">
                    Bloc recapitulatif
                </label>
                <label style="display:flex;flex-direction:row;align-items:center;gap:8px;font-weight:600">
                    <input type="checkbox" name="month_show_footer" value="1" <?= (int)$tpl['month']['show_footer'] ? 'checked' : '' ?> style="width:16px;min-height:0">
                    Pied de page (visa)
                </label>
            </div>
            <h3 style="font-size:14px;margin:0 0 8px;color:var(--muted)">Colonnes — Recettes</h3>
            <?= column_editor('month_receipt_col', $rcols) ?>
            <h3 style="font-size:14px;margin:16px 0 8px;color:var(--muted)">Colonnes — Depenses</h3>
            <?= column_editor('month_expense_col', $ecols) ?>
        </section>

        <section class="panel">
            <h2>Bilan annuel</h2>
            <p style="color:var(--muted);margin-bottom:14px;font-size:13px">Variable dans le titre : <code>{{year}}</code></p>
            <div class="grid-form" style="margin-bottom:16px">
                <label class="wide">Titre du document
                    <input name="year_title" value="<?= h($tpl['year']['title']) ?>">
                </label>
            </div>
            <?= column_editor('year_col', $ycols) ?>
        </section>

        <section class="panel">
            <h2>Bilan par classe</h2>
            <p style="color:var(--muted);margin-bottom:14px;font-size:13px">Variables dans le titre : <code>{{class}}</code>, <code>{{year}}</code></p>
            <div class="grid-form" style="margin-bottom:16px">
                <label class="wide">Titre du document
                    <input name="class_title" value="<?= h($tpl['class']['title']) ?>">
                </label>
            </div>
            <?= column_editor('class_col', $ccols) ?>
        </section>

        <div style="padding-bottom:24px">
            <button>Enregistrer les modeles</button>
        </div>
    </form>
    <script>
    function moveRow(btn, dir) {
        var tr    = btn.closest('tr');
        var tbody = tr.closest('tbody');
        if (dir < 0 && tr.previousElementSibling) {
            tbody.insertBefore(tr, tr.previousElementSibling);
        } else if (dir > 0 && tr.nextElementSibling) {
            tbody.insertBefore(tr.nextElementSibling, tr);
        }
        reindexTbody(tbody);
    }
    function reindexTbody(tbody) {
        Array.from(tbody.rows).forEach(function(row, i) {
            row.querySelectorAll('input[name]').forEach(function(inp) {
                inp.name = inp.name.replace(/\[\d+\]/, '[' + i + ']');
            });
        });
    }
    </script>
    <?php
}
