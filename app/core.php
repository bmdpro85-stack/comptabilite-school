<?php
declare(strict_types=1);

const STORAGE_FILE = __DIR__ . '/../data/storage.json';
const TEMPLATE_FILE = __DIR__ . '/../Recette Excel.xltx';
const FICHE_FILE    = __DIR__ . '/../fiche de paiement.xltx';
const AUTH_FILE     = __DIR__ . '/../data/auth.json';

// ── Authentification ─────────────────────────────────────────────────────────

function load_auth(): array
{
    if (!file_exists(AUTH_FILE)) {
        return ['users' => []];
    }
    return json_decode(file_get_contents(AUTH_FILE) ?: '', true) ?: ['users' => []];
}

function save_auth(array $auth): void
{
    file_put_contents(AUTH_FILE, json_encode($auth, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
}

function csrf_token(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return (string)$_SESSION['csrf_token'];
}

function csrf_verify(): bool
{
    $token = (string)($_POST['csrf_token'] ?? '');
    return $token !== '' && hash_equals(csrf_token(), $token);
}

function auth_find_user(array $auth, string $username): int|false
{
    foreach ($auth['users'] as $i => $user) {
        if ($user['username'] === $username) {
            return $i;
        }
    }
    return false;
}

function auth_is_locked(array $user): bool
{
    if (!empty($user['lockout_until']) && time() < (int)$user['lockout_until']) {
        return true;
    }
    return false;
}

function auth_attempt(string $username, string $password): bool
{
    $auth = load_auth();
    $idx  = auth_find_user($auth, $username);

    if ($idx === false) {
        // Ne pas révéler si l'utilisateur existe
        usleep(random_int(50000, 150000));
        return false;
    }

    $user = &$auth['users'][$idx];

    // Vérifier le blocage
    if (auth_is_locked($user)) {
        return false;
    }

    if (!password_verify($password, (string)$user['password_hash'])) {
        $user['failed_attempts'] = (int)($user['failed_attempts'] ?? 0) + 1;
        if ($user['failed_attempts'] >= 5) {
            $user['lockout_until']   = time() + 900; // 15 minutes
            $user['failed_attempts'] = 0;
        }
        save_auth($auth);
        return false;
    }

    // Succès : réinitialiser les compteurs
    $user['failed_attempts'] = 0;
    $user['lockout_until']   = null;
    save_auth($auth);
    return true;
}

function auth_add_user(string $username, string $password, string $role = 'user'): string
{
    if (trim($username) === '' || strlen($password) < 8) {
        return 'Le nom et un mot de passe d\'au moins 8 caractères sont requis.';
    }
    $auth = load_auth();
    if (auth_find_user($auth, $username) !== false) {
        return 'Ce nom d\'utilisateur existe déjà.';
    }
    $auth['users'][] = [
        'id'              => time(),
        'username'        => trim($username),
        'password_hash'   => password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]),
        'role'            => $role,
        'failed_attempts' => 0,
        'lockout_until'   => null,
    ];
    save_auth($auth);
    return '';
}

function auth_delete_user(string $username): void
{
    $auth = load_auth();
    $auth['users'] = array_values(array_filter($auth['users'], fn(array $u): bool => $u['username'] !== $username));
    save_auth($auth);
}

function auth_change_password(string $username, string $old, string $new): string
{
    if (strlen($new) < 8) {
        return 'Le nouveau mot de passe doit faire au moins 8 caractères.';
    }
    $auth = load_auth();
    $idx  = auth_find_user($auth, $username);
    if ($idx === false) {
        return 'Utilisateur introuvable.';
    }
    if (!password_verify($old, (string)$auth['users'][$idx]['password_hash'])) {
        return 'Mot de passe actuel incorrect.';
    }
    $auth['users'][$idx]['password_hash'] = password_hash($new, PASSWORD_BCRYPT, ['cost' => 12]);
    save_auth($auth);
    return '';
}

function current_user(): array
{
    return $_SESSION['auth_user'] ?? [];
}

function current_role(): string
{
    return (string)(current_user()['role'] ?? '');
}

function month_names(): array
{
    return [
        1 => 'Janvier', 2 => 'Fevrier', 3 => 'Mars', 4 => 'Avril',
        5 => 'Mai', 6 => 'Juin', 7 => 'Juillet', 8 => 'Aout',
        9 => 'Septembre', 10 => 'Octobre', 11 => 'Novembre', 12 => 'Decembre',
    ];
}

function default_store(): array
{
    return [
        'settings' => [
            'school_name' => 'Ecole XXXX',
            'address' => 'Mon adresse',
            'phone' => '77 777 XX XX',
            'currency' => 'fcfa',
            'opening_balance' => -230,
            'receipt_types' => [
                'Mensualite',
                'Inscription',
                'Uniforme',
                'Photocopie',
                'Bibliotheque',
                'Assurance',
                'Examen',
                'Frais de dossier',
                'Avance mensualite',
                'Transport',
                'Versement special',
                'Autre recette',
            ],
            'receipt_labels' => [
                'Mensualite du mois',
                'Inscription annuelle',
                'Achat uniforme',
                'Frais photocopie',
                'Frais bibliotheque',
                'Frais assurance',
                'Frais examen',
                'Frais de dossier',
                'Avance mensualite',
                'Paiement transport',
                'Versement special',
                'Autre recette',
            ],
            'export_templates' => [
                'month' => [
                    'title'            => 'Journal de caisse du mois de {{month}} {{year}}',
                    'show_school_info' => 1,
                    'show_summary'     => 1,
                    'show_footer'      => 1,
                    'receipt_columns'  => [
                        ['field' => 'date',        'header' => 'Date',      'width' => 12, 'active' => 1],
                        ['field' => 'piece_no',    'header' => 'N° piece',  'width' => 12, 'active' => 1],
                        ['field' => 'description', 'header' => 'Libelle',   'width' => 24, 'active' => 1],
                        ['field' => 'payer_name',  'header' => 'Nom',       'width' => 18, 'active' => 0],
                        ['field' => 'class_name',  'header' => 'Classe',    'width' => 10, 'active' => 0],
                        ['field' => 'paid_month',  'header' => 'Mois paye', 'width' => 12, 'active' => 0],
                        ['field' => 'type',        'header' => 'Type',      'width' => 14, 'active' => 0],
                        ['field' => 'amount',      'header' => 'Montant',   'width' => 12, 'active' => 1],
                    ],
                    'expense_columns' => [
                        ['field' => 'date',        'header' => 'Date',      'width' => 12, 'active' => 1],
                        ['field' => 'piece_no',    'header' => 'N° piece',  'width' => 12, 'active' => 1],
                        ['field' => 'category',    'header' => 'Categorie', 'width' => 16, 'active' => 0],
                        ['field' => 'description', 'header' => 'Libelle',   'width' => 42, 'active' => 1],
                        ['field' => 'amount',      'header' => 'Montant',   'width' => 12, 'active' => 1],
                    ],
                ],
                'year' => [
                    'title'   => 'Bilan annuel {{year}}',
                    'columns' => [
                        ['field' => 'month',    'header' => 'Mois',          'width' => 18, 'active' => 1],
                        ['field' => 'opening',  'header' => 'Solde reporte', 'width' => 16, 'active' => 1],
                        ['field' => 'receipts', 'header' => 'Recettes',      'width' => 16, 'active' => 1],
                        ['field' => 'expenses', 'header' => 'Depenses',      'width' => 16, 'active' => 1],
                        ['field' => 'closing',  'header' => 'Solde final',   'width' => 16, 'active' => 1],
                    ],
                ],
                'class' => [
                    'title'   => 'Bilan classe {{class}} - {{year}}',
                    'columns' => [
                        ['field' => 'date',        'header' => 'Date',      'width' => 14, 'active' => 1],
                        ['field' => 'piece_no',    'header' => 'Piece',     'width' => 12, 'active' => 1],
                        ['field' => 'payer_name',  'header' => 'Nom',       'width' => 34, 'active' => 1],
                        ['field' => 'paid_month',  'header' => 'Mois',      'width' => 14, 'active' => 1],
                        ['field' => 'type',        'header' => 'Type',      'width' => 16, 'active' => 1],
                        ['field' => 'description', 'header' => 'Libelle',   'width' => 20, 'active' => 0],
                        ['field' => 'amount',      'header' => 'Montant',   'width' => 14, 'active' => 1],
                    ],
                ],
            ],
        ],
        'classes' => [],
        'students' => [],
        'payments' => [],
        'expenses' => [],
        'counters' => [
            'classes' => 1,
            'students' => 1,
            'payments' => 1,
            'expenses' => 1,
        ],
    ];
}

function load_store(): array
{
    if (!file_exists(STORAGE_FILE)) {
        $store = default_store();
        if (file_exists(TEMPLATE_FILE)) {
            $store = seed_from_template($store, TEMPLATE_FILE);
        }
        save_store($store);
        return $store;
    }

    $json = file_get_contents(STORAGE_FILE);
    $store = json_decode($json ?: '', true);
    if (!is_array($store)) {
        $store = default_store();
    }

    return array_replace_recursive(default_store(), $store);
}

function save_store(array $store): void
{
    file_put_contents(STORAGE_FILE, json_encode($store, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
}

function h(mixed $value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

function money(mixed $value): string
{
    return number_format((float)$value, 0, ',', ' ');
}

function input_string(string $key, string $default = ''): string
{
    return trim((string)($_POST[$key] ?? $_GET[$key] ?? $default));
}

function input_int(string $key, int $default = 0): int
{
    return (int)($_POST[$key] ?? $_GET[$key] ?? $default);
}

function redirect_to(string $path): never
{
    header('Location: ' . $path);
    exit;
}

function next_id(array &$store, string $bucket): int
{
    $id = (int)($store['counters'][$bucket] ?? 1);
    $store['counters'][$bucket] = $id + 1;
    return $id;
}

function find_class_name(array $store, int $id): string
{
    foreach ($store['classes'] as $class) {
        if ((int)$class['id'] === $id) {
            return (string)$class['name'];
        }
    }
    return '';
}

function student_label(array $student): string
{
    $matricule = $student['matricule'] ? $student['matricule'] . ' - ' : '';
    return $matricule . $student['full_name'] . ' (' . $student['class_name'] . ')';
}

function month_range(int $year, int $month): array
{
    $start = sprintf('%04d-%02d-01', $year, $month);
    $end = date('Y-m-t', strtotime($start));
    return [$start, $end];
}

function in_month(string $date, int $year, int $month): bool
{
    if ($date === '') {
        return false;
    }
    return substr($date, 0, 7) === sprintf('%04d-%02d', $year, $month);
}

function receipts_for_month(array $store, int $year, int $month, ?string $class = null): array
{
    $items = array_filter($store['payments'], function (array $payment) use ($year, $month, $class): bool {
        if (!in_month((string)$payment['date'], $year, $month)) {
            return false;
        }
        return $class === null || $class === '' || ($payment['class_name'] ?? '') === $class;
    });
    usort($items, fn(array $a, array $b): int => strcmp($a['date'], $b['date']) ?: strcmp($a['piece_no'], $b['piece_no']));
    return array_values($items);
}

function expenses_for_month(array $store, int $year, int $month): array
{
    $items = array_filter($store['expenses'], fn(array $expense): bool => in_month((string)$expense['date'], $year, $month));
    usort($items, fn(array $a, array $b): int => strcmp($a['date'], $b['date']) ?: strcmp($a['piece_no'], $b['piece_no']));
    return array_values($items);
}

function total_amount(array $items): float
{
    return array_reduce($items, fn(float $sum, array $row): float => $sum + (float)$row['amount'], 0.0);
}

function balance_before_month(array $store, int $year, int $month): float
{
    $limit = sprintf('%04d-%02d-01', $year, $month);
    $balance = (float)$store['settings']['opening_balance'];

    foreach ($store['payments'] as $payment) {
        if (($payment['date'] ?? '') < $limit) {
            $balance += (float)$payment['amount'];
        }
    }
    foreach ($store['expenses'] as $expense) {
        if (($expense['date'] ?? '') < $limit) {
            $balance -= (float)$expense['amount'];
        }
    }

    return $balance;
}

function monthly_summary(array $store, int $year, int $month): array
{
    $receipts = receipts_for_month($store, $year, $month);
    $expenses = expenses_for_month($store, $year, $month);
    $opening = balance_before_month($store, $year, $month);
    $receiptTotal = total_amount($receipts);
    $expenseTotal = total_amount($expenses);

    return [
        'opening' => $opening,
        'receipts' => $receipts,
        'expenses' => $expenses,
        'receipt_total' => $receiptTotal,
        'expense_total' => $expenseTotal,
        'closing' => $opening + $receiptTotal - $expenseTotal,
    ];
}

function infer_class_from_label(string $label): string
{
    $known = ['2nde', '1er', '1ER', '1', '3e', '3é', '4e', 'CE1', 'CP', 'CI', 'CFEE', 'TL'];
    foreach ($known as $class) {
        if (preg_match('/\b' . preg_quote($class, '/') . '\b/u', $label)) {
            return strtoupper($class) === '1ER' ? '1er' : $class;
        }
    }
    return '';
}

function seed_from_template(array $store, string $path): array
{
    $zip = new ZipArchive();
    if ($zip->open($path) !== true) {
        return $store;
    }

    $stringsXml = $zip->getFromName('xl/sharedStrings.xml') ?: '';
    $sheetXml = $zip->getFromName('xl/worksheets/sheet1.xml') ?: '';
    $zip->close();

    if ($stringsXml === '' || $sheetXml === '') {
        return $store;
    }

    $shared = [];
    $strings = simplexml_load_string($stringsXml);
    if ($strings !== false) {
        foreach ($strings->children('http://schemas.openxmlformats.org/spreadsheetml/2006/main')->si as $si) {
            $parts = [];
            foreach ($si->xpath('.//*[local-name()="t"]') ?: [] as $text) {
                $parts[] = (string)$text;
            }
            $shared[] = implode('', $parts);
        }
    }

    $sheet = simplexml_load_string($sheetXml);
    if ($sheet === false) {
        return $store;
    }

    $rows = [];
    foreach ($sheet->xpath('//*[local-name()="row"]') ?: [] as $row) {
        $rowNumber = (int)$row['r'];
        if ($rowNumber < 9 || $rowNumber > 123) {
            continue;
        }
        foreach ($row->xpath('./*[local-name()="c"]') ?: [] as $cell) {
            $ref = (string)$cell['r'];
            $col = preg_replace('/\d+/', '', $ref);
            $type = (string)$cell['t'];
            $raw = (string)($cell->xpath('./*[local-name()="v"]')[0] ?? '');
            $value = $type === 's' && $raw !== '' ? ($shared[(int)$raw] ?? $raw) : $raw;
            $rows[$rowNumber][$col] = $value;
        }
    }

    $classes = [];
    foreach ($rows as $row) {
        if (!empty($row['C']) && !empty($row['E'])) {
            $class = infer_class_from_label((string)$row['C']);
            if ($class !== '') {
                $classes[$class] = true;
            }
        }
    }
    foreach (array_keys($classes) as $className) {
        $store['classes'][] = [
            'id' => next_id($store, 'classes'),
            'name' => $className,
            'monthly_fee' => 0,
        ];
    }

    foreach ($rows as $row) {
        if (!empty($row['C']) && !empty($row['E'])) {
            $label = trim((string)$row['C']);
            $class = infer_class_from_label($label);
            $store['payments'][] = [
                'id' => next_id($store, 'payments'),
                'date' => excel_or_text_date((string)($row['A'] ?? ''), 2026, 4),
                'piece_no' => (string)($row['B'] ?? ''),
                'student_id' => 0,
                'payer_name' => payer_from_label($label),
                'class_name' => $class,
                'paid_month' => 'Avril',
                'year' => 2026,
                'type' => str_contains(strtolower($label), 'mensual') ? 'Mensualite' : 'Recette',
                'description' => $label,
                'amount' => (float)$row['E'],
            ];
        }
        if (!empty($row['H']) && !empty($row['I'])) {
            $store['expenses'][] = [
                'id' => next_id($store, 'expenses'),
                'date' => excel_or_text_date((string)($row['F'] ?? ''), 2026, 4),
                'piece_no' => (string)($row['G'] ?? ''),
                'category' => infer_expense_category((string)$row['H']),
                'description' => trim((string)$row['H']),
                'amount' => (float)$row['I'],
            ];
        }
    }

    return $store;
}

function excel_or_text_date(string $value, int $fallbackYear, int $fallbackMonth): string
{
    $value = trim($value);
    if ($value === '') {
        return sprintf('%04d-%02d-01', $fallbackYear, $fallbackMonth);
    }
    if (is_numeric($value) && (float)$value > 20000) {
        $timestamp = ((int)$value - 25569) * 86400;
        return gmdate('Y-m-d', $timestamp);
    }
    if (preg_match('/^(\d{1,2})\.(\d{1,2})\.(\d{2,4})$/', $value, $m)) {
        $year = (int)$m[3];
        if ($year < 100) {
            $year += 2000;
        }
        return sprintf('%04d-%02d-%02d', $year, (int)$m[2], (int)$m[1]);
    }
    if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $value)) {
        return $value;
    }
    return sprintf('%04d-%02d-01', $fallbackYear, $fallbackMonth);
}

function payer_from_label(string $label): string
{
    $label = preg_replace('/\s+mensualit[eé].*$/iu', '', $label);
    $label = preg_replace('/\s+versement.*$/iu', '', $label);
    return trim((string)$label);
}

function infer_expense_category(string $label): string
{
    $low = mb_strtolower($label);
    return match (true) {
        str_contains($low, 'salaire') => 'Salaires',
        str_contains($low, 'eau') => 'Eau',
        str_contains($low, 'woy') || str_contains($low, 'waya') => 'Electricite',
        str_contains($low, 'internet') => 'Internet',
        str_contains($low, 'papier') || str_contains($low, 'colle') || str_contains($low, 'cartouche') => 'Fournitures',
        str_contains($low, 'transport') => 'Transport',
        default => 'Autres',
    };
}

function amount_to_french(int $number): string
{
    if ($number === 0) {
        return 'zero';
    }
    if ($number < 0) {
        return 'moins ' . amount_to_french(abs($number));
    }

    $units = ['', 'un', 'deux', 'trois', 'quatre', 'cinq', 'six', 'sept', 'huit', 'neuf', 'dix', 'onze', 'douze', 'treize', 'quatorze', 'quinze', 'seize'];
    $tens = ['', 'dix', 'vingt', 'trente', 'quarante', 'cinquante', 'soixante'];

    $under100 = function (int $n) use (&$under100, $units, $tens): string {
        if ($n < 17) return $units[$n];
        if ($n < 20) return 'dix-' . $units[$n - 10];
        if ($n < 70) {
            $ten = intdiv($n, 10);
            $unit = $n % 10;
            return $tens[$ten] . ($unit ? ($unit === 1 ? ' et un' : '-' . $units[$unit]) : '');
        }
        if ($n < 80) return 'soixante-' . $under100($n - 60);
        if ($n === 80) return 'quatre-vingts';
        return 'quatre-vingt-' . $under100($n - 80);
    };

    $under1000 = function (int $n) use (&$under1000, $under100): string {
        if ($n < 100) return $under100($n);
        $hundreds = intdiv($n, 100);
        $rest = $n % 100;
        $prefix = $hundreds === 1 ? 'cent' : amount_to_french($hundreds) . ' cent';
        if ($rest === 0 && $hundreds > 1) $prefix .= 's';
        return $rest ? $prefix . ' ' . $under100($rest) : $prefix;
    };

    if ($number < 1000) return $under1000($number);
    if ($number < 1000000) {
        $thousands = intdiv($number, 1000);
        $rest = $number % 1000;
        $prefix = $thousands === 1 ? 'mille' : amount_to_french($thousands) . ' mille';
        return $rest ? $prefix . ' ' . $under1000($rest) : $prefix;
    }
    $millions = intdiv($number, 1000000);
    $rest = $number % 1000000;
    $prefix = amount_to_french($millions) . ' million' . ($millions > 1 ? 's' : '');
    return $rest ? $prefix . ' ' . amount_to_french($rest) : $prefix;
}

function create_xlsx(string $sheetName, array $rows, array $merges = [], array $widths = []): string
{
    $tmp = tempnam(sys_get_temp_dir(), 'xlsx_');
    $zip = new ZipArchive();
    $zip->open($tmp, ZipArchive::OVERWRITE);

    $zip->addFromString('[Content_Types].xml', '<?xml version="1.0" encoding="UTF-8"?>'
        . '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        . '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        . '<Default Extension="xml" ContentType="application/xml"/>'
        . '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        . '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        . '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        . '</Types>');
    $zip->addFromString('_rels/.rels', '<?xml version="1.0" encoding="UTF-8"?>'
        . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        . '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        . '</Relationships>');
    $zip->addFromString('xl/_rels/workbook.xml.rels', '<?xml version="1.0" encoding="UTF-8"?>'
        . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        . '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        . '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        . '</Relationships>');
    $zip->addFromString('xl/workbook.xml', '<?xml version="1.0" encoding="UTF-8"?>'
        . '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        . '<sheets><sheet name="' . xml_escape(substr($sheetName, 0, 31)) . '" sheetId="1" r:id="rId1"/></sheets></workbook>');
    $zip->addFromString('xl/styles.xml', xlsx_styles());
    $zip->addFromString('xl/worksheets/sheet1.xml', xlsx_sheet_xml($rows, $merges, $widths));
    $zip->close();

    return $tmp;
}

function xlsx_styles(): string
{
    return '<?xml version="1.0" encoding="UTF-8"?>'
        . '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        . '<fonts count="3"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="14"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
        . '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FFEAF2F8"/><bgColor indexed="64"/></patternFill></fill></fills>'
        . '<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border><border><left style="thin"/><right style="thin"/><top style="thin"/><bottom style="thin"/><diagonal/></border></borders>'
        . '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        . '<cellXfs count="5"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1" applyAlignment="1"><alignment horizontal="center"/></xf><xf numFmtId="0" fontId="2" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center"/></xf><xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1"/><xf numFmtId="0" fontId="2" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1"/></cellXfs>'
        . '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>';
}

function xlsx_sheet_xml(array $rows, array $merges, array $widths): string
{
    $xml = '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">';
    if ($widths) {
        $xml .= '<cols>';
        foreach ($widths as $col => $width) {
            $xml .= '<col min="' . (int)$col . '" max="' . (int)$col . '" width="' . (float)$width . '" customWidth="1"/>';
        }
        $xml .= '</cols>';
    }
    $xml .= '<sheetData>';
    foreach ($rows as $r => $row) {
        $rowNum = $r + 1;
        $xml .= '<row r="' . $rowNum . '">';
        foreach ($row as $c => $cell) {
            $colNum = $c + 1;
            $ref = xlsx_col($colNum) . $rowNum;
            $value = is_array($cell) ? ($cell['value'] ?? '') : $cell;
            $style = is_array($cell) ? (int)($cell['style'] ?? 0) : 0;
            if ($value === null || $value === '') {
                $xml .= '<c r="' . $ref . '" s="' . $style . '"/>';
            } elseif (is_numeric($value) && !is_string($value)) {
                $xml .= '<c r="' . $ref . '" s="' . $style . '"><v>' . $value . '</v></c>';
            } else {
                $xml .= '<c r="' . $ref . '" s="' . $style . '" t="inlineStr"><is><t>' . xml_escape((string)$value) . '</t></is></c>';
            }
        }
        $xml .= '</row>';
    }
    $xml .= '</sheetData>';
    if ($merges) {
        $xml .= '<mergeCells count="' . count($merges) . '">';
        foreach ($merges as $merge) {
            $xml .= '<mergeCell ref="' . xml_escape($merge) . '"/>';
        }
        $xml .= '</mergeCells>';
    }
    $xml .= '</worksheet>';
    return $xml;
}

function xlsx_col(int $number): string
{
    $name = '';
    while ($number > 0) {
        $number--;
        $name = chr(65 + ($number % 26)) . $name;
        $number = intdiv($number, 26);
    }
    return $name;
}

function xml_escape(string $value): string
{
    return htmlspecialchars($value, ENT_XML1 | ENT_COMPAT, 'UTF-8');
}

function download_file(string $path, string $filename): never
{
    header('Content-Type: application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    header('Content-Disposition: attachment; filename="' . $filename . '"');
    header('Content-Length: ' . filesize($path));
    readfile($path);
    unlink($path);
    exit;
}
