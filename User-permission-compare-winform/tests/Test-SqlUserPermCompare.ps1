<#
  Offline tests for SqlUserPermCompare.ps1 (no SQL Server needed).
    pwsh -File tests/Test-SqlUserPermCompare.ps1           # run tests
    pwsh -File tests/Test-SqlUserPermCompare.ps1 -ShowScript  # also print the sample sync script
#>
param([switch]$ShowScript)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$tool = Join-Path $root 'SqlUserPermCompare.ps1'

$script:fail = 0; $script:pass = 0
function Check([string]$Name, [scriptblock]$Test) {
    try { $ok = & $Test } catch { $ok = $false; $err = $_.Exception.Message }
    if ($ok) { $script:pass++; Write-Host "PASS  $Name" -ForegroundColor Green }
    else { $script:fail++; Write-Host "FAIL  $Name $err" -ForegroundColor Red }
}

# 1. syntax
$tokens = $null; $errors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($tool, [ref]$tokens, [ref]$errors)
Check 'script parses without syntax errors' { $errors.Count -eq 0 }
if ($errors.Count) { $errors | ForEach-Object { Write-Host "  $($_.Extent.StartLineNumber): $($_.Message)" } ; exit 1 }

# load everything except the WinForms region (System.Drawing is unavailable off Windows)
$src = Get-Content -Raw -Path $tool
$cut = $src.IndexOf('#region ---------------------------------------------------------------- WinForms UI')
$core = Join-Path ([IO.Path]::GetTempPath()) 'SqlUserPermCompare.core.ps1'
Set-Content -Path $core -Value $src.Substring(0, $cut) -Encoding UTF8
. $core -NoGui

# 2. guardrail: every built-in catalog query must be accepted
foreach ($k in $script:Sql.Keys) {
    Check "guard accepts built-in query $k" { Assert-ReadOnlySql -Sql $script:Sql[$k] }
}
foreach ($k in $script:Sql.Keys) {
    $q = $script:Sql[$k]
    Check "sql structure ok: $k (COLLATE placement, parentheses, CASE/END)" {
        $noStr = [regex]::Replace($q, "N?'(?:[^']|'')*'", "''")
        $badCollate = $noStr -match '(?i)(,|\bAS\s+\w+|\bEND|\bTHEN|\bELSE|\bSELECT)\s+COLLATE\b'
        $open = ([regex]::Matches($noStr, '\(')).Count; $close = ([regex]::Matches($noStr, '\)')).Count
        $case = ([regex]::Matches($noStr, '(?i)\bCASE\b')).Count; $end = ([regex]::Matches($noStr, '(?i)\bEND\b')).Count
        (-not $badCollate) -and ($open -eq $close) -and ($case -eq $end)
    }
}
Check 'guard accepts central-server default query' { Assert-ReadOnlySql "SELECT DISTINCT [ServerName] AS server_name FROM [dbo].[Servers] WHERE [ServerName] IS NOT NULL" }
Check 'guard accepts keyword inside string literal' { Assert-ReadOnlySql "SELECT name FROM sys.objects WHERE name = N'DROP TABLE x; DELETE'" }
Check 'guard accepts keyword as bracketed identifier' { Assert-ReadOnlySql "SELECT [Update], [Delete] FROM dbo.T" }

$bad = @(
    "SELECT 1; DROP TABLE dbo.x",
    "UPDATE dbo.t SET a = 1",
    "DELETE FROM dbo.t",
    "EXEC sp_who",
    "SELECT * INTO dbo.copy FROM dbo.t",
    "WITH c AS (SELECT 1 AS a) DELETE FROM dbo.t",
    "SELECT 1 /* hidden */ ; INSERT dbo.t VALUES (1)",
    "GRANT SELECT ON dbo.t TO x",
    "SELECT 1`nGO`nDROP LOGIN x",
    "DECLARE @a int = 1; SELECT @a",
    "SELECT * FROM OPENROWSET('SQLNCLI', 'x', 'y')",
    "SELECT 'unterminated",
    "  -- only a comment",
    "SELECT 1 WAITFOR DELAY '00:01'",
    "use master",
    "ALTER LOGIN x DISABLE"
)
foreach ($b in $bad) {
    Check "guard rejects: $($b -replace "`n", ' ')" { try { Assert-ReadOnlySql $b; $false } catch { $_.Exception.Message -like 'READ-ONLY GUARD*' } }
}

# 3. mock comparison  (reference = PROD, target = DEV)
function MockPerm($class, $perm, $state, $type, $schema, $name, $col = $null, $sub = $null) {
    ConvertTo-PermObject ([pscustomobject]@{ class = $class; class_desc = ''; permission_name = $perm; state_desc = $state; securable_type = $type; schema_name = $schema; securable_name = $name; column_name = $col; securable_subtype = $sub })
}
function Login($name, $type = 'S', $sid = '0x01') {
    [pscustomobject]@{ PrincipalId = 300; Name = $name; Type = $type; TypeDesc = $(if ($type -eq 'S') { 'SQL_LOGIN' } else { 'WINDOWS_LOGIN' }); IsDisabled = $false; DefaultDatabase = 'master'; DefaultLanguage = 'us_english'; SidHex = $sid; PolicyChecked = $true; ExpirationChecked = $false; PasswordHash = $null }
}
$srvInvRef = @{ 'server_principal|sysadmin' = 'SERVER_ROLE'; 'server_principal|ssis_monitor' = 'SERVER_ROLE'; 'database|master' = 'ONLINE'; 'database|etl' = 'ONLINE'; 'database|ssisdb' = 'ONLINE' }
$srvInvTgt = @{ 'server_principal|sysadmin' = 'SERVER_ROLE'; 'database|master' = 'ONLINE'; 'database|etl' = 'ONLINE'; 'database|ssisdb' = 'ONLINE' }

$refSnap = [pscustomobject]@{ ServerName = 'PRODSQL01'; Login = (Login 'ssisuser' 'S' '0xAA'); Inventory = $srvInvRef
    ServerRoles = @([pscustomobject]@{ Name = 'ssis_monitor'; IsFixed = $false })
    ServerPerms = @((MockPerm 100 'CONNECT SQL' 'GRANT' 'SERVER' $null '(server)'), (MockPerm 100 'VIEW SERVER STATE' 'GRANT' 'SERVER' $null '(server)')) }
$tgtSnap = [pscustomobject]@{ ServerName = 'DEVSQL01'; Login = (Login 'ssisuser' 'S' '0xBB'); Inventory = $srvInvTgt
    ServerRoles = @(); ServerPerms = @((MockPerm 100 'CONNECT SQL' 'GRANT' 'SERVER' $null '(server)')) }

$opt = @{ RefLogin = 'ssisuser'; TargetLogin = 'ssisuser'; IncludeRolePerms = $true; IncludeRevokes = $true; IncludeSsis = $true; IncludeHash = $false; RefIsProd = $true; TargetIsProd = $false }

$user = { param($principalId) [pscustomobject]@{ PrincipalId = $principalId; Name = 'ssisuser'; Type = 'S'; TypeDesc = 'SQL_USER'; DefaultSchema = 'dbo'; SidHex = '0x'; AuthType = 'INSTANCE'; MappedLogin = 'ssisuser'; SidMatchesLogin = $true } }

$refEtl = [pscustomobject]@{ Database = 'ETL'; Exists = $true; Error = $null; User = (& $user 5)
    Roles = @([pscustomobject]@{ Name = 'db_datareader'; IsFixed = $true; PrincipalId = 16390 }, [pscustomobject]@{ Name = 'etl_exec'; IsFixed = $false; PrincipalId = 9 })
    Perms = @(
        (MockPerm 0 'CONNECT' 'GRANT' 'DATABASE' $null 'ETL'),
        (MockPerm 3 'EXECUTE' 'GRANT' 'SCHEMA' $null 'stage'),
        (MockPerm 1 'EXECUTE' 'GRANT' 'SQL_STORED_PROCEDURE' 'dbo' 'usp_LoadOrders'),
        (MockPerm 1 'SELECT' 'GRANT' 'USER_TABLE' 'dbo' 'OrdersArchive'),
        (MockPerm 1 'UPDATE' 'GRANT' 'USER_TABLE' 'dbo' 'Customers' 'Email'),
        (MockPerm 1 'SELECT' 'GRANT_WITH_GRANT_OPTION' 'VIEW' 'rpt' 'vSales'),
        (MockPerm 1 'EXECUTE' 'DENY' 'SQL_SCALAR_FUNCTION' 'dbo' 'fn_Secret'))
    RolePerms = @{ etl_exec = @((MockPerm 3 'EXECUTE' 'GRANT' 'SCHEMA' $null 'etl')) }
    Inventory = @{}; SsisPerms = @(); SsisInventory = @{} }
$tgtEtl = [pscustomobject]@{ Database = 'ETL'; Exists = $true; Error = $null; User = (& $user 7)
    Roles = @([pscustomobject]@{ Name = 'db_datareader'; IsFixed = $true; PrincipalId = 16390 }, [pscustomobject]@{ Name = 'db_datawriter'; IsFixed = $true; PrincipalId = 16391 })
    Perms = @(
        (MockPerm 0 'CONNECT' 'GRANT' 'DATABASE' $null 'ETL'),
        (MockPerm 1 'SELECT' 'GRANT' 'VIEW' 'rpt' 'vSales'),
        (MockPerm 1 'EXECUTE' 'GRANT' 'SQL_SCALAR_FUNCTION' 'dbo' 'fn_Secret'),
        (MockPerm 1 'DELETE' 'GRANT' 'USER_TABLE' 'dbo' 'Customers'))
    RolePerms = @{}
    Inventory = @{ 'schema||dbo' = 'SCHEMA'; 'schema||stage' = 'SCHEMA'; 'schema||rpt' = 'SCHEMA'; 'object|dbo|usp_loadorders' = 'SQL_STORED_PROCEDURE'; 'object|dbo|customers' = 'USER_TABLE'; 'object|rpt|vsales' = 'VIEW'; 'object|dbo|fn_secret' = 'SQL_SCALAR_FUNCTION'; 'database_principal||db_datareader' = 'DATABASE_ROLE' }
    SsisPerms = @(); SsisInventory = @{} }

$refSsis = [pscustomobject]@{ Database = 'SSISDB'; Exists = $true; Error = $null; User = (& $user 11); Roles = @(); Perms = @(); RolePerms = @{}; Inventory = @{}
    SsisPerms = @(
        [pscustomobject]@{ ObjectType = 1; PermissionType = 1; IsDeny = $false; Folder = 'Finance'; ObjectName = ''; Key = '1|finance||1' },
        [pscustomobject]@{ ObjectType = 2; PermissionType = 3; IsDeny = $false; Folder = 'Finance'; ObjectName = 'GL_Load'; Key = '2|finance|gl_load|3' },
        [pscustomobject]@{ ObjectType = 2; PermissionType = 3; IsDeny = $false; Folder = 'HR'; ObjectName = 'Payroll'; Key = '2|hr|payroll|3' })
    SsisInventory = @{} }
$tgtSsis = [pscustomobject]@{ Database = 'SSISDB'; Exists = $true; Error = $null; User = $null; Roles = @(); Perms = @(); RolePerms = @{}; Inventory = @{ 'schema||dbo' = 'SCHEMA' }
    SsisPerms = @(); SsisInventory = @{ '1|finance|' = $true; '2|finance|gl_load' = $true } }

$refSales = [pscustomobject]@{ Database = 'Sales'; Exists = $true; Error = $null; User = (& $user 5); Roles = @(); Perms = @((MockPerm 1 'SELECT' 'GRANT' 'USER_TABLE' 'dbo' 'Orders')); RolePerms = @{}; Inventory = @{}; SsisPerms = @(); SsisInventory = @{} }
$tgtSales = [pscustomobject]@{ Database = 'Sales'; Exists = $false; Error = 'Cannot open database "Sales"'; User = $null; Roles = @(); Perms = @(); RolePerms = @{}; Inventory = @{}; SsisPerms = @(); SsisInventory = @{} }

$srv = Compare-ServerLevel -RefSnap $refSnap -TgtSnap $tgtSnap -Opt $opt
$rows = New-Object System.Collections.Generic.List[object]
foreach ($r in $srv.Rows) { $rows.Add($r) }
$missing = New-Object System.Collections.Generic.List[string]
foreach ($pair in @(@('ETL', $refEtl, $tgtEtl), @('SSISDB', $refSsis, $tgtSsis), @('Sales', $refSales, $tgtSales))) {
    $c = Compare-Database -Database $pair[0] -RefDb $pair[1] -TgtDb $pair[2] -Opt $opt -ServerState $srv.State -TargetServerName 'DEVSQL01'
    if ($c.State.TargetMissing) { $missing.Add($pair[0]) }
    foreach ($r in $c.Rows) { $rows.Add($r) }
}
function Build([bool]$prodTarget) {
    $o = $opt.Clone(); $o.TargetIsProd = $prodTarget
    $res = [pscustomobject]@{ Generated = Get-Date; GeneratedBy = 'tester'; GeneratedOn = 'box'; ReferenceServerName = 'PRODSQL01'; TargetServerName = 'DEVSQL01'
        Options = $o; Databases = @('ETL', 'SSISDB', 'Sales'); MissingTargetDbs = $missing; NeedsEditLock = [bool]$srv.State.NeedsEditLock; Rows = $rows; Script = '' }
    Build-SyncScript -Result $res
}

$sql = Build $false
$sqlProd = Build $true

function Row($sec, $perm) { $rows | Where-Object { $_.Securable -eq $sec -and $_.Permission -eq $perm } | Select-Object -First 1 }

Check 'server: CONNECT SQL matches across differently named servers' { ($rows | Where-Object { $_.Permission -eq 'CONNECT SQL' }).Status -eq $script:StatusMatch }
Check 'server: missing VIEW SERVER STATE scripted' { $sql -match 'GRANT VIEW SERVER STATE TO \[ssisuser\];' }
Check 'server: user-defined server role missing on target is BLOCKED' { (Row 'ssis_monitor' 'MEMBER').Status -eq $script:StatusBlocked }
Check 'db: missing proc EXECUTE scripted with existence guard' { $sql -match "IF OBJECT_ID\(N'\[dbo\]\.\[usp_LoadOrders\]'\) IS NOT NULL\s+GRANT EXECUTE ON OBJECT::\[dbo\]\.\[usp_LoadOrders\] TO \[ssisuser\];" }
Check 'db: schema EXECUTE scripted' { $sql -match 'GRANT EXECUTE ON SCHEMA::\[stage\] TO \[ssisuser\];' }
Check 'db: table missing on target is BLOCKED with explicit note' { $r = Row 'dbo.OrdersArchive' 'SELECT'; $r.Status -eq $script:StatusBlocked -and $r.Note -match 'DOES NOT EXIST' }
Check 'db: blocked grant is commented out' { $sql -match '(?m)^-- GRANT SELECT ON OBJECT::\[dbo\]\.\[OrdersArchive\]' -and $sql -notmatch '(?m)^GRANT SELECT ON OBJECT::\[dbo\]\.\[OrdersArchive\]' }
Check 'db: column-level grant uses COL_LENGTH guard' { $sql -match "COL_LENGTH\(N'\[dbo\]\.\[Customers\]', N'Email'\)" }
Check 'db: GRANT->WITH GRANT OPTION difference' { (Row 'rpt.vSales' 'SELECT').Status -eq $script:StatusDiffers -and $sql -match 'WITH GRANT OPTION;' }
Check 'db: DENY vs GRANT difference scripts DENY' { $sql -match 'DENY EXECUTE ON OBJECT::\[dbo\]\.\[fn_Secret\] TO \[ssisuser\];' }
Check 'db: extra DELETE on target -> commented REVOKE' { $sql -match '(?m)^-- REVOKE DELETE ON OBJECT::\[dbo\]\.\[Customers\] FROM \[ssisuser\];' }
Check 'db: missing user-defined role created + member added' { $sql -match 'CREATE ROLE \[etl_exec\] AUTHORIZATION \[dbo\];\s+ALTER ROLE \[etl_exec\] ADD MEMBER \[ssisuser\];' }
Check 'db: role permissions scripted for role' { $sql -match 'GRANT EXECUTE ON SCHEMA::\[etl\] TO \[etl_exec\];' -or ((Row 'etl' 'EXECUTE').Status -eq $script:StatusBlocked) }
Check 'db: extra fixed role on target -> commented DROP MEMBER' { $sql -match '-- ALTER ROLE \[db_datawriter\] DROP MEMBER \[ssisuser\];' }
Check 'ssisdb: user missing -> CREATE USER FOR LOGIN' { $sql -match 'CREATE USER \[ssisuser\] FOR LOGIN \[ssisuser\] WITH DEFAULT_SCHEMA = \[dbo\];' }
Check 'ssisdb: project permission scripted via catalog.grant_permission' { $sql -match 'EXEC catalog\.grant_permission @object_type = 2' }
Check 'ssisdb: missing project is BLOCKED' { (Row 'Project [HR]\[Payroll]' 'EXECUTE').Status -eq $script:StatusBlocked }
Check 'missing database reported and BLOCKED' { (Row 'Sales' '').Status -eq $script:StatusBlocked -and (Row 'dbo.Orders' 'SELECT').Note -match 'Database missing' }
Check 'missing database: no USE [Sales] emitted' { $sql -notmatch 'USE \[Sales\];' }
Check 'script: wrong-server guard targets DEVSQL01' { $sql -match "IF UPPER\(@this_server\) <> UPPER\(N'DEVSQL01'\)" -and $sql -match 'SET NOEXEC ON;' }
Check 'script: wrong-database guard after USE' { $sql -match "IF DB_NAME\(\) <> N'ETL'" }
Check 'script: no PROD LOCK when target not prod' { $sql -notmatch 'PROD LOCK START' }
Check 'script: PROD LOCK present when target is prod' { $sqlProd -match 'PROD LOCK START' -and $sqlProd -match 'RAISERROR\(N''PROD LOCK' }
Check 'script: PROD LOCK precedes first change' { $sqlProd.IndexOf('PROD LOCK START') -lt $sqlProd.IndexOf('USE [master]') }
Check 'script: never contains DROP LOGIN/DROP USER' { $sql -notmatch 'DROP (LOGIN|USER)' }

# missing login -> CREATE LOGIN + EDIT LOCK
$srv2 = Compare-ServerLevel -RefSnap $refSnap -TgtSnap ([pscustomobject]@{ ServerName = 'DEVSQL01'; Login = $null; Inventory = $srvInvTgt; ServerRoles = @(); ServerPerms = @() }) -Opt $opt
$r2 = [pscustomobject]@{ Generated = Get-Date; GeneratedBy = 't'; GeneratedOn = 'b'; ReferenceServerName = 'PRODSQL01'; TargetServerName = 'DEVSQL01'; Options = $opt; Databases = @(); MissingTargetDbs = @(); NeedsEditLock = [bool]$srv2.State.NeedsEditLock; Rows = $srv2.Rows; Script = '' }
$sql2 = Build-SyncScript -Result $r2
Check 'missing SQL login -> CREATE LOGIN with placeholder + EDIT LOCK' { $sql2 -match 'CREATE LOGIN \[ssisuser\] WITH PASSWORD = N''<<SET_PASSWORD_HERE>>''' -and $sql2 -match 'EDIT LOCK START' }
$winRef = $refSnap.PSObject.Copy(); $winRef.Login = Login 'CORP\svc_ssis' 'U'
$o3 = $opt.Clone(); $o3.RefLogin = 'CORP\svc_ssis'; $o3.TargetLogin = 'CORPDEV\svc_ssis'
$srv3 = Compare-ServerLevel -RefSnap $winRef -TgtSnap ([pscustomobject]@{ ServerName = 'DEVSQL01'; Login = $null; Inventory = $srvInvTgt; ServerRoles = @(); ServerPerms = @() }) -Opt $o3
Check 'missing Windows login -> CREATE LOGIN FROM WINDOWS with target name' { ($srv3.Rows | Where-Object Category -eq 'Login').Script -match 'CREATE LOGIN \[CORPDEV\\svc_ssis\] FROM WINDOWS' -and -not $srv3.State.NeedsEditLock }

if ($ShowScript) { Write-Host "`n===== SAMPLE SYNC SCRIPT (target flagged PROD) =====`n"; Write-Host $sqlProd }
$sqlProd | Set-Content -Path (Join-Path $root 'samples/Sample-SyncScript.sql') -Encoding UTF8

Write-Host "`n$($script:pass) passed, $($script:fail) failed"
if ($script:fail) { exit 1 }
