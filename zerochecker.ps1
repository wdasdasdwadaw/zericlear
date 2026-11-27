# ============================================================
#  ZERO CHECKER  -  проверка на стороннее ПО (Minecraft)
#  Только чтение. Ничего не удаляет и не отправляет в сеть.
#  Запуск:  irm <короткая-ссылка> | iex
# ============================================================
& {
$ErrorActionPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
try { $Host.UI.RawUI.WindowTitle = 'ZERO CHECKER' } catch {}

# --- включаем ANSI/VT в консоли ---
try {
    Add-Type -Namespace SSW -Name K -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern IntPtr GetStdHandle(int n);
[DllImport("kernel32.dll")] public static extern bool GetConsoleMode(IntPtr h, out uint m);
[DllImport("kernel32.dll")] public static extern bool SetConsoleMode(IntPtr h, uint m);
'@
    $hnd = [SSW.K]::GetStdHandle(-11); $cm = [uint32]0
    [void][SSW.K]::GetConsoleMode($hnd, [ref]$cm)
    [void][SSW.K]::SetConsoleMode($hnd, [uint32]($cm -bor 4))
} catch {}
Add-Type -AssemblyName System.IO.Compression.FileSystem

# ------------------------- базовое -------------------------
$e    = [char]27
$R    = "${e}[0m"
$BOLD = "${e}[1m"
$INV  = "${e}[7m"
function Gr([int]$v) { if ($v -lt 0) { $v = 0 }; if ($v -gt 255) { $v = 255 }; "${e}[38;2;${v};${v};${v}m" }
function W($s) { [Console]::Write($s) }
function Cut($s, [int]$n) { if ($null -eq $s) { return '' }; if ($s.Length -gt $n) { $s.Substring(0, [Math]::Max(1, $n - 1)) + '…' } else { $s } }
function Cls { W "${e}[2J${e}[H" }

$WinW = [Console]::WindowWidth
$WinH = [Console]::WindowHeight
$M    = ' ' * [Math]::Max(0, [int](($WinW - 66) / 2))
$MLen = $M.Length

$State    = @{ Status = '' }
$Findings = New-Object System.Collections.ArrayList
$Seen     = New-Object 'System.Collections.Generic.HashSet[string]'
$IsAdmin  = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# ------------------------- сигнатуры -------------------------
$StrongList = 'meteor[ _-]?client|wurst|impact[ _-]?client|aristois|liquid[ _-]?bounce|future[ _-]?client|vape[ _-]?(v\d|lite|client|launcher)|vapev4|novoline|astolfo|rusher[ _-]?hack|huzuni|konas|phobos|salhack|thunder[ _-]?hack|bleach[ _-]?hack|lambda[ _-]?client|tenacity[ _-]?client|sigma[ _-]?client|cheat[ _-]?engine|process[ _-]?hacker|auto[ _-]?clicker|doomsday[ _-]?client|kill[ _-]?aura|aimbot|trigger[ _-]?bot|kami[ _-]?blue|inertia[ _-]?client|drip[ _-]?client|ares[ _-]?client|zeroday|skilled[ _-]?client|entropy[ _-]?client|whiteout|slinky|prestige[ _-]?client'
$WeakList   = 'x-?ray|free[ _-]?cam|clicker|jitter|inject|hack|cheat|macro|bypass|loader|spoofer|crack'
$JarList    = 'meteordevelopment|net/wurstclient|me/zeroeightsix|liquidbounce|rusherhack|bleachhack|thunderhack|impactclient|aristois|huzuni|konas|salhack|cc/novoline|vape'
$StrongRx = New-Object Text.RegularExpressions.Regex($StrongList, 'IgnoreCase')
$WeakRx   = New-Object Text.RegularExpressions.Regex($WeakList,   'IgnoreCase')
$JarRx    = New-Object Text.RegularExpressions.Regex($JarList,    'IgnoreCase')

function Test-Name($s) {
    if (-not $s) { return $null }
    if ($StrongRx.IsMatch($s)) { return 'HIGH' }
    if ($WeakRx.IsMatch($s))   { return 'LOW' }
    return $null
}
function Add-F($cat, $sev, $name, $detail) {
    $k = "$cat|$name|$detail"
    if ($Seen.Add($k)) {
        [void]$Findings.Add([pscustomobject]@{ Cat = $cat; Sev = $sev; Name = $name; Detail = $detail })
    }
}
function Scan-Jar($path) {
    $hit = $null
    try {
        $z = [IO.Compression.ZipFile]::OpenRead($path)
        $n = 0
        foreach ($en in $z.Entries) {
            $n++; if ($n -gt 4000) { break }
            if ($JarRx.IsMatch($en.FullName)) { $hit = $en.FullName; break }
        }
        $z.Dispose()
    } catch {}
    return $hit
}

# ------------------------- модули проверки -------------------------
function Scan-Procs {
    foreach ($p in Get-Process) {
        $s = Test-Name $p.ProcessName; $d = 'процесс'
        if (-not $s) { $s = Test-Name $p.MainWindowTitle; $d = 'заголовок окна: ' + $p.MainWindowTitle }
        if ($s) { Add-F 'Процессы' $s $p.ProcessName "$d (PID $($p.Id))" }
    }
    Get-CimInstance Win32_Process -Filter "Name='javaw.exe' OR Name='java.exe'" | ForEach-Object {
        $cl = $_.CommandLine
        if ($cl -match '(?i)-javaagent') { Add-F 'Процессы' 'MED' 'java -javaagent' (Cut $cl 140) }
        if ($cl -match '(?i)-agentpath|-Xbootclasspath/a') { Add-F 'Процессы' 'MED' 'java agent / bootclasspath' (Cut $cl 140) }
    }
}
function Scan-MC {
    $mc = Join-Path $env:APPDATA '.minecraft'
    if (-not (Test-Path $mc)) { Add-F 'Minecraft' 'INFO' '.minecraft не найден' $mc; return }
    Get-ChildItem (Join-Path $mc 'mods') -Filter *.jar -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
        $s = Test-Name $_.Name
        if ($s) { Add-F 'Моды' $s $_.Name $_.FullName }
        $hit = Scan-Jar $_.FullName
        if ($hit) { Add-F 'Моды' 'HIGH' $_.Name ('внутри jar: ' + $hit) }
    }
    foreach ($sub in 'versions', 'resourcepacks', 'shaderpacks', 'config') {
        Get-ChildItem (Join-Path $mc $sub) -ErrorAction SilentlyContinue | ForEach-Object {
            $s = Test-Name $_.Name
            if ($s) { Add-F 'Minecraft' $s $_.Name $_.FullName }
        }
    }
    Get-ChildItem $mc -ErrorAction SilentlyContinue | ForEach-Object {
        $s = Test-Name $_.Name
        if ($s) { Add-F 'Minecraft' $s $_.Name $_.FullName }
    }
}
function Scan-Recent {
    $rp = Join-Path $env:APPDATA 'Microsoft\Windows\Recent'
    Get-ChildItem $rp -Filter *.lnk -ErrorAction SilentlyContinue | ForEach-Object {
        $s = Test-Name $_.Name
        if ($s) { Add-F 'Недавние' $s $_.BaseName ('открыт: ' + $_.LastWriteTime.ToString('dd.MM.yyyy HH:mm')) }
    }
}
function Scan-Folders {
    foreach ($root in $env:APPDATA, $env:LOCALAPPDATA, $env:USERPROFILE) {
        Get-ChildItem $root -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $s = Test-Name $_.Name
            if ($s) { Add-F 'Папки' $s $_.Name $_.FullName }
        }
    }
}
function Scan-Files {
    $dirs = @(
        (Join-Path $env:USERPROFILE 'Downloads'),
        [Environment]::GetFolderPath('Desktop'),
        [Environment]::GetFolderPath('MyDocuments')
    )
    foreach ($d in $dirs) {
        Get-ChildItem $d -Recurse -Depth 2 -File -ErrorAction SilentlyContinue | ForEach-Object {
            $s = Test-Name $_.Name
            if ($s) { Add-F 'Файлы' $s $_.Name $_.FullName }
        }
    }
}
function Scan-Prefetch {
    $pf = "$env:SystemRoot\Prefetch"
    $items = Get-ChildItem $pf -Filter *.pf -ErrorAction SilentlyContinue
    if (-not $items) {
        if (-not $IsAdmin) { Add-F 'Prefetch' 'INFO' 'Prefetch недоступен' 'запустите PowerShell от имени администратора' }
        return
    }
    foreach ($i in $items) {
        $s = Test-Name $i.Name
        if ($s) { Add-F 'Prefetch' $s $i.Name ('запуск: ' + $i.LastWriteTime.ToString('dd.MM.yyyy HH:mm')) }
    }
}
function Scan-Recycle {
    try {
        $sh = New-Object -ComObject Shell.Application
        foreach ($it in $sh.NameSpace(10).Items()) {
            $s = Test-Name $it.Name
            if ($s) { Add-F 'Корзина' $s $it.Name 'удалённый файл в корзине' }
        }
    } catch {}
}
function Scan-Mui {
    $k = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache'
    $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
    if (-not $p) { return }
    foreach ($prop in $p.PSObject.Properties) {
        if ($prop.Name -like 'PS*') { continue }
        $s = Test-Name $prop.Name
        if ($s) { Add-F 'Реестр' $s (Split-Path $prop.Name -Leaf) $prop.Name }
    }
}

# ------------------------- анимации -------------------------
function Fade-Text($row, $text, [int]$lv, [int]$frames = 8) {
    for ($i = 1; $i -le $frames; $i++) {
        $t = $i / $frames; $t = 1 - [Math]::Pow(1 - $t, 3)
        $g = [int](20 + ($lv - 20) * $t)
        [Console]::SetCursorPosition(0, $row)
        W ($M + (Gr $g) + $text + $R + "${e}[K")
        Start-Sleep -Milliseconds 16
    }
}
function Type-At($col, $row, $text, [int]$lv, [int]$ms = 14) {
    [Console]::SetCursorPosition($col, $row)
    W (Gr $lv)
    foreach ($ch in $text.ToCharArray()) { W $ch; Start-Sleep -Milliseconds $ms }
    W $R
}
function Wipe-Line($row, [int]$width, [int]$lv) {
    $step = 4
    for ($n = $step; $n -le $width + $step - 1; $n += $step) {
        $c = [Math]::Min($n, $width)
        [Console]::SetCursorPosition(0, $row)
        W ($M + (Gr $lv) + ('─' * $c) + $R)
        Start-Sleep -Milliseconds 6
    }
}
function Draw-Bar($row, [double]$pct) {
    $wd = 44
    $f = $pct / 100 * $wd
    $whole = [int][Math]::Floor($f); if ($whole -gt $wd) { $whole = $wd }
    $fr = [int][Math]::Floor(($f - $whole) * 8)
    $parts = ' ▏▎▍▌▋▊▉'
    if ($whole -lt $wd) { $part = [string]$parts[$fr]; $rest = $wd - $whole - 1 } else { $part = ''; $rest = 0 }
    [Console]::SetCursorPosition(0, $row)
    W ($M + (Gr 90) + '[' + (Gr 245) + ('█' * $whole) + $part + (Gr 55) + ('░' * $rest) + (Gr 90) + '] ' + (Gr 245) + ('{0,3}%' -f [int]$pct) + $R + "${e}[K")
}
function Move-Bar($row, [double]$from, [double]$to) {
    $n = 16
    for ($i = 1; $i -le $n; $i++) {
        $t = $i / $n; $t = 1 - [Math]::Pow(1 - $t, 3)
        Draw-Bar $row ($from + ($to - $from) * $t)
        Start-Sleep -Milliseconds 14
    }
}

# ------------------------- главный экран -------------------------
$Logo = @(
    '███████╗███████╗',
    '██╔════╝██╔════╝',
    '███████╗███████╗',
    '╚════██║╚════██║',
    '███████║███████║',
    '╚══════╝╚══════╝'
)
$Items = @('Быстрая проверка', 'Полная проверка', 'Результаты', 'Сохранить отчёт', 'Выход')
$Descs = @(
    'Процессы, моды, недавние файлы  ·  несколько секунд',
    'Быстрая + AppData, загрузки, Prefetch, корзина, реестр',
    'Показать находки последнего сканирования',
    'Сохранить .txt отчёт на рабочий стол',
    'Закрыть программу'
)
$MenuTop = 11

function Draw-Logo([int]$g) {
    for ($i = 0; $i -lt $Logo.Count; $i++) {
        [Console]::SetCursorPosition(0, 1 + $i)
        W ($M + (Gr $g) + $Logo[$i] + $R + "${e}[K")
    }
}
function Draw-Main-Static {
    Cls
    Draw-Logo 245
    $c = $MLen + 21
    [Console]::SetCursorPosition($c, 2); W ((Gr 245) + $BOLD + 'C H E C K E R' + $R)
    [Console]::SetCursorPosition($c, 3); W ((Gr 130) + 'проверка на стороннее ПО' + $R)
    [Console]::SetCursorPosition($c, 4); W ((Gr 85)  + 'Minecraft  ·  визуальный режим' + $R)
    [Console]::SetCursorPosition(0, 8);  W ($M + (Gr 70) + ('─' * 66) + $R)
}
function Intro {
    Cls
    $steps = 16
    for ($i = 1; $i -le $steps; $i++) {
        $t = $i / $steps; $t = 1 - [Math]::Pow(1 - $t, 3)
        Draw-Logo ([int](15 + 230 * $t))
        Start-Sleep -Milliseconds 22
    }
    $c = $MLen + 21
    Type-At $c 2 'C H E C K E R' 245 35
    Type-At $c 3 'проверка на стороннее ПО' 130 12
    Type-At $c 4 'Minecraft  ·  визуальный режим' 85 10
    Wipe-Line 8 66 70
}
function Draw-Menu($b, [int]$cur, [double]$master, [int]$flash = -1) {
    [Console]::SetCursorPosition(0, $MenuTop - 1)
    W ($M + (Gr (75 * $master)) + 'МЕНЮ' + $R + "${e}[K")
    for ($i = 0; $i -lt $Items.Count; $i++) {
        $lv = [int]((80 + 175 * $b[$i]) * $master)
        $shift = ' ' * [int][Math]::Round($b[$i] * 3)
        if ($b[$i] -gt 0.5) { $mark = '▌'; $st = $BOLD } else { $mark = ' '; $st = '' }
        if ($i -eq $flash) { $st = $INV + $BOLD }
        $txt = '{0}{1} [{2}]  {3}' -f $shift, $mark, ($i + 1), $Items[$i]
        [Console]::SetCursorPosition(0, $MenuTop + $i)
        W ($M + (Gr $lv) + $st + $txt + $R + "${e}[K")
    }
    $dl = [int]((50 + 110 * $b[$cur]) * $master)
    [Console]::SetCursorPosition(0, $MenuTop + $Items.Count + 1)
    W ($M + (Gr $dl) + '» ' + $Descs[$cur] + $R + "${e}[K")
}
function Menu-Loop([int]$sel) {
    $n = $Items.Count
    $b = New-Object 'double[]' $n
    $b[$sel] = 1.0
    $cur = $sel; $master = 0.0
    if ($IsAdmin) { $adm = 'права администратора: да' } else { $adm = 'права администратора: нет  (Prefetch будет пропущен)' }
    [Console]::SetCursorPosition(0, $MenuTop + $n + 3)
    W ($M + (Gr 70) + $adm + $R + "${e}[K")
    [Console]::SetCursorPosition(0, $MenuTop + $n + 4)
    W ($M + (Gr 140) + $State.Status + $R + "${e}[K")
    [Console]::SetCursorPosition(0, $MenuTop + $n + 6)
    W ($M + (Gr 60) + '↑ ↓  выбор     Enter  открыть     1-5  быстро     Esc  выход' + $R + "${e}[K")
    while ($true) {
        $busy = $false
        if ($master -lt 1) { $master = [Math]::Min(1.0, $master + 0.09); $busy = $true }
        for ($i = 0; $i -lt $n; $i++) {
            if ($i -eq $cur) { $t = 1.0 } else { $t = 0.0 }
            $d = $t - $b[$i]
            if ([Math]::Abs($d) -gt 0.01) { $b[$i] += $d * 0.35; $busy = $true } else { $b[$i] = $t }
        }
        Draw-Menu $b $cur $master
        if ([Console]::KeyAvailable) {
            $k = [Console]::ReadKey($true)
            switch ($k.Key) {
                'UpArrow'   { $cur = ($cur - 1 + $n) % $n }
                'DownArrow' { $cur = ($cur + 1) % $n }
                'Enter' {
                    for ($f = 0; $f -lt 2; $f++) {
                        Draw-Menu $b $cur 1.0 $cur; Start-Sleep -Milliseconds 70
                        Draw-Menu $b $cur 1.0;      Start-Sleep -Milliseconds 70
                    }
                    return $cur
                }
                'Escape' { return ($n - 1) }
                default {
                    if ("$($k.KeyChar)" -match '^[1-5]$') { return ([int]"$($k.KeyChar)" - 1) }
                }
            }
        }
        if ($busy) { Start-Sleep -Milliseconds 16 } else { Start-Sleep -Milliseconds 30 }
    }
}

# ------------------------- сканирование -------------------------
function Count-Sev($s) { @($Findings | Where-Object { $_.Sev -eq $s }).Count }

function Draw-Live {
    [Console]::SetCursorPosition(0, 9); W ($M + (Gr 75) + 'ПОСЛЕДНИЕ НАХОДКИ' + $R + "${e}[K")
    $last = @($Findings | Where-Object { $_.Sev -ne 'INFO' } | Select-Object -Last 6)
    for ($i = 0; $i -lt 6; $i++) {
        [Console]::SetCursorPosition(0, 10 + $i)
        if ($i -lt $last.Count) {
            $f = $last[$i]
            switch ($f.Sev) { 'HIGH' { $lv = 255 } 'MED' { $lv = 200 } default { $lv = 120 } }
            W ($M + (Gr $lv) + ('[{0,-4}] ' -f $f.Sev) + (Cut $f.Name 52) + $R + "${e}[K")
            Start-Sleep -Milliseconds 35
        } else { W "${e}[K" }
    }
}

function Run-Scan([string]$mode) {
    $Findings.Clear(); $Seen.Clear()
    $all = @(
        @{ N = 'Процессы и окна';          F = 'Scan-Procs';    Q = $true  },
        @{ N = 'Папка .minecraft и моды';  F = 'Scan-MC';       Q = $true  },
        @{ N = 'Недавние файлы';           F = 'Scan-Recent';   Q = $true  },
        @{ N = 'Папки AppData / профиль';  F = 'Scan-Folders';  Q = $false },
        @{ N = 'Загрузки / Стол / Документы'; F = 'Scan-Files'; Q = $false },
        @{ N = 'Prefetch';                 F = 'Scan-Prefetch'; Q = $false },
        @{ N = 'Корзина';                  F = 'Scan-Recycle';  Q = $false },
        @{ N = 'Реестр (MuiCache)';        F = 'Scan-Mui';      Q = $false }
    )
    if ($mode -eq 'quick') { $steps = @($all | Where-Object { $_.Q }); $title = 'БЫСТРАЯ ПРОВЕРКА' } else { $steps = $all; $title = 'ПОЛНАЯ ПРОВЕРКА' }
    Cls
    Fade-Text 1 ((Gr 245) + $BOLD + 'С К А Н И Р О В А Н И Е' + $R + (Gr 90) + '   ·   ' + $title) 255 10
    Wipe-Line 2 66 70
    Draw-Bar 4 0
    $pct = 0.0; $done = 0; $total = $steps.Count
    foreach ($s in $steps) {
        Fade-Text 6 ('▸ ' + $s.N) 230 6
        try { & $s.F } catch {}
        $done++
        $new = 100.0 * $done / $total
        Move-Bar 4 $pct $new; $pct = $new
        [Console]::SetCursorPosition(0, 7)
        W ($M + (Gr 130) + ('найдено: {0}   HIGH {1} · MED {2} · LOW {3}' -f (@($Findings | Where-Object { $_.Sev -ne 'INFO' }).Count), (Count-Sev 'HIGH'), (Count-Sev 'MED'), (Count-Sev 'LOW')) + $R + "${e}[K")
        Draw-Live
    }
    Fade-Text 6 '✔ Готово' 255 8
    Start-Sleep -Milliseconds 600
}

# ------------------------- результаты -------------------------
function Sev-Order($f) { switch ($f.Sev) { 'HIGH' { 0 } 'MED' { 1 } 'LOW' { 2 } default { 3 } } }

function Wait-Key { while (-not [Console]::KeyAvailable) { Start-Sleep -Milliseconds 30 }; [void][Console]::ReadKey($true) }

function Draw-Results($list, [int]$off, [int]$per, [double]$master) {
    for ($r = 0; $r -lt $per; $r++) {
        $idx = $off + $r
        [Console]::SetCursorPosition(0, 7 + $r * 2)
        if ($idx -lt $list.Count) {
            $f = $list[$idx]
            switch ($f.Sev) {
                'HIGH' { $tag = $INV + $BOLD + ' HIGH ' + $R; $lv = 255 }
                'MED'  { $tag = (Gr 230) + $BOLD + '[ MED]' + $R; $lv = 225 }
                'LOW'  { $tag = (Gr 130) + '[ LOW]' + $R; $lv = 150 }
                default { $tag = (Gr 90) + '[INFO]' + $R; $lv = 110 }
            }
            $lw = [Math]::Min(100, $WinW - $MLen - 4)
            W ($M + $tag + ' ' + (Gr ([int]($lv * $master))) + (Cut $f.Name 40) + (Gr ([int](80 * $master))) + '  ' + (Cut $f.Cat 14) + $R + "${e}[K")
            [Console]::SetCursorPosition(0, 8 + $r * 2)
            W ($M + '       ' + (Gr ([int](100 * $master))) + (Cut $f.Detail ($lw - 8)) + $R + "${e}[K")
        } else {
            W "${e}[K"
            [Console]::SetCursorPosition(0, 8 + $r * 2); W "${e}[K"
        }
    }
    $pages = [Math]::Max(1, [int][Math]::Ceiling($list.Count / $per))
    $pg = [int][Math]::Floor($off / $per) + 1
    [Console]::SetCursorPosition(0, $WinH - 2)
    W ($M + (Gr 60) + ('↑ ↓ прокрутка   PgUp/PgDn   Esc назад      стр. {0}/{1}' -f $pg, $pages) + $R + "${e}[K")
}

function Show-Results {
    Cls
    $list = @($Findings | Sort-Object @{ e = { Sev-Order $_ } }, Cat)
    $hi = Count-Sev 'HIGH'; $me = Count-Sev 'MED'; $lo = Count-Sev 'LOW'
    Fade-Text 1 ((Gr 245) + $BOLD + 'Р Е З У Л Ь Т А Т Ы' + $R) 255 8
    Wipe-Line 2 66 70
    if ($list.Count -eq 0 -or ($hi + $me + $lo) -eq 0) {
        Fade-Text 4 '✔ Подозрительных следов не найдено' 255 10
        Fade-Text 6 'Это не гарантия: проверьте вручную, если есть сомнения.' 110 8
        if ($list.Count -gt 0) {
            Fade-Text 8 'Служебные заметки:' 120 4
            $r = 0
            foreach ($f in $list) { [Console]::SetCursorPosition(0, 9 + $r); W ($M + (Gr 100) + (Cut ($f.Name + ' - ' + $f.Detail) 64) + $R); $r++ }
        }
        Fade-Text ($WinH - 2) 'любая клавиша - назад' 60 4
        Wait-Key; return
    }
    if ($hi -gt 0)      { $v = $INV + $BOLD + ' ОБНАРУЖЕНЫ ПОДОЗРИТЕЛЬНЫЕ СЛЕДЫ ' + $R }
    elseif ($me -gt 0)  { $v = (Gr 255) + $BOLD + 'ТРЕБУЕТ РУЧНОЙ ПРОВЕРКИ' + $R }
    else                { $v = (Gr 170) + 'СЛАБЫЕ СОВПАДЕНИЯ  (возможны ложные)' + $R }
    [Console]::SetCursorPosition(0, 4); W ($M + $v)
    [Console]::SetCursorPosition(0, 5); W ($M + (Gr 130) + ('HIGH {0}  ·  MED {1}  ·  LOW {2}' -f $hi, $me, $lo) + $R)
    $per = [Math]::Max(2, [int][Math]::Floor(($WinH - 11) / 2))
    $off = 0
    for ($m2 = 1; $m2 -le 8; $m2++) { Draw-Results $list $off $per ($m2 / 8); Start-Sleep -Milliseconds 18 }
    while ($true) {
        while (-not [Console]::KeyAvailable) { Start-Sleep -Milliseconds 30 }
        $k = [Console]::ReadKey($true)
        $max = [Math]::Max(0, $list.Count - $per)
        switch ($k.Key) {
            'UpArrow'   { $off = [Math]::Max(0, $off - 1) }
            'DownArrow' { $off = [Math]::Min($max, $off + 1) }
            'PageUp'    { $off = [Math]::Max(0, $off - $per) }
            'PageDown'  { $off = [Math]::Min($max, $off + $per) }
            'Home'      { $off = 0 }
            'End'       { $off = $max }
            'Escape'    { return }
            'Enter'     { return }
            'Q'         { return }
        }
        Draw-Results $list $off $per 1.0
    }
}

function Save-Report {
    if ($Findings.Count -eq 0) { $State.Status = '! Нет данных: сначала запустите проверку'; return }
    $path = Join-Path ([Environment]::GetFolderPath('Desktop')) ('ss_report_{0}.txt' -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
    $sb = New-Object Text.StringBuilder
    [void]$sb.AppendLine('SS CHECKER REPORT  ' + (Get-Date -Format 'dd.MM.yyyy HH:mm:ss'))
    [void]$sb.AppendLine('Пользователь: ' + $env:USERNAME + '   ПК: ' + $env:COMPUTERNAME)
    [void]$sb.AppendLine('Совпадения по именам - это индикаторы, а не доказательство.')
    [void]$sb.AppendLine(('-' * 70))
    foreach ($f in ($Findings | Sort-Object @{ e = { Sev-Order $_ } }, Cat)) {
        [void]$sb.AppendLine(('[{0,-4}] {1}  ({2})' -f $f.Sev, $f.Name, $f.Cat))
        [void]$sb.AppendLine('       ' + $f.Detail)
    }
    try {
        [IO.File]::WriteAllText($path, $sb.ToString(), (New-Object Text.UTF8Encoding($true)))
        $State.Status = '✔ Сохранено: ' + (Cut $path 54)
    } catch { $State.Status = '! Не удалось сохранить отчёт' }
}

# ------------------------- запуск -------------------------
try {
    W "${e}[?25l"
    Intro
    $sel = 0
    while ($true) {
        $sel = Menu-Loop $sel
        switch ($sel) {
            0 { Run-Scan 'quick'; Show-Results; $sel = 2 }
            1 { Run-Scan 'full';  Show-Results; $sel = 2 }
            2 { Show-Results }
            3 { Save-Report }
            4 { break }
        }
        if ($sel -eq 4) { break }
        Draw-Main-Static
    }
    Cls
    Fade-Text 2 'До встречи.' 200 12
    Start-Sleep -Milliseconds 300
    Cls
} finally {
    W "${e}[?25h${e}[0m"
    try { [Console]::SetCursorPosition(0, 0) } catch {}
}
}