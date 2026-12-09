<#
.SYNOPSIS
    SQL Server login/user permission comparer (READ-ONLY) with a WinForms UI.

.DESCRIPTION
    Compares one login (for example "ssisuser") between a REFERENCE server (source of truth,
    e.g. PROD) and a TARGET server (the one to be brought in line, e.g. DEV):

      Server level : login existence/type/state/default database, server role membership,
                     server permissions (CONNECT SQL, VIEW SERVER STATE, IMPERSONATE, endpoints ...)
      Database     : user existence and login mapping (orphan detection), default schema,
                     database role membership, database-level permissions, schema permissions,
                     object permissions (tables, views, procedures, functions, synonyms, sequences,
                     column-level grants), types, XML schema collections, certificates, keys,
                     assemblies, Service Broker objects, full-text catalogs
      Roles        : permissions granted to user-defined roles the user belongs to (optional)
      SSISDB       : SSIS catalog folder / project / environment permissions (optional)

    It shows every difference in a grid and produces a T-SQL sync script for the TARGET that
    you review and run yourself. The tool NEVER executes the generated script.

    READ-ONLY GUARDRAILS
      * Every statement this tool sends is validated: it must be one SELECT/WITH statement and
        must not contain any data/definition/permission-changing keyword (INSERT, UPDATE, DELETE,
        MERGE, DROP, ALTER, CREATE, GRANT, REVOKE, DENY, EXEC, INTO, USE, SET, ...).
      * Every statement runs inside a transaction that is always rolled back.
      * There is no code path that sends the generated script to a server.
      * Connections are tagged "Application Name = SqlUserPermCompare (read-only)" for auditing.

    GENERATED SCRIPT GUARDRAILS
      * Wrong-server guard: stops (SET NOEXEC ON) unless SERVERPROPERTY('ServerName') equals the
        target server name captured during the compare.
      * Wrong-database guard after every USE.
      * PROD LOCK: if the target is ticked as PROD the script contains a lock block that stops
        execution until a person deliberately deletes it.
      * EDIT LOCK: if a SQL login must be created without a known password hash the script is
        locked until the password placeholder is replaced and the lock block deleted.
      * Object grants are wrapped in IF OBJECT_ID(...) IS NOT NULL so missing objects are skipped
        with a message instead of failing.

.PARAMETER NoGui
    Load the functions only (used by the test script). No window is shown.

.NOTES
    Requires Windows PowerShell 5.1 (or PowerShell 7 on Windows) and System.Data.SqlClient.
    The account running the tool needs VIEW ANY DEFINITION (or sysadmin) on both servers,
    otherwise catalog views hide rows and the comparison can report false differences.
#>
[CmdletBinding()]
param(
    [switch]$NoGui
)

$ErrorActionPreference = 'Stop'

$script:AppName    = 'SqlUserPermCompare'
$script:AppVersion = '1.0.0'
$script:CacheDir   = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) $script:AppName
$script:CacheFile  = Join-Path $script:CacheDir 'settings.json'
$script:ProdNamePattern = '(?i)(^|[^a-z])(prd|prod|production|live)([^a-z]|$)'

#region ---------------------------------------------------------------- Helpers

function ConvertFrom-DbValue {
    param($Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $null }
    return $Value
}

function Get-QuotedName {
    # [name] with ] escaped
    param([string]$Name)
    if ($null -eq $Name) { return '[]' }
    return '[' + $Name.Replace(']', ']]') + ']'
}

function Get-SqlLiteral {
    # N'text' with ' escaped
    param([string]$Text)
    if ($null -eq $Text) { return 'NULL' }
    return "N'" + $Text.Replace("'", "''") + "'"
}

function Get-QuotedMultipartName {
    # "dbo.Servers" -> [dbo].[Servers] ; "[dbo].[My.Table]" handled
    param([string]$Name)
    $parts = New-Object System.Collections.Generic.List[string]
    $rx = [regex]'\[((?:[^\]]|\]\])+)\]|([^.\[\]]+)'
    foreach ($m in $rx.Matches($Name)) {
        if ($m.Groups[1].Success) { $parts.Add($m.Groups[1].Value.Replace(']]', ']')) }
        else { $parts.Add($m.Groups[2].Value.Trim()) }
    }
    if ($parts.Count -lt 1 -or $parts.Count -gt 3) { throw "Invalid object name '$Name'." }
    return (($parts | ForEach-Object { Get-QuotedName $_ }) -join '.')
}

function Test-LooksLikeProd {
    param([string]$ServerName)
    if ([string]::IsNullOrWhiteSpace($ServerName)) { return $false }
    return [regex]::IsMatch($ServerName, $script:ProdNamePattern)
}

#endregion

#region ---------------------------------------------------------------- Read-only guardrail

$script:ForbiddenKeywords = @(
    'INSERT','UPDATE','DELETE','MERGE','TRUNCATE','DROP','ALTER','CREATE','RENAME',
    'GRANT','REVOKE','DENY','EXEC','EXECUTE','SP_EXECUTESQL','XP_CMDSHELL',
    'BACKUP','RESTORE','DBCC','KILL','SHUTDOWN','RECONFIGURE','CHECKPOINT',
    'BULK','OPENROWSET','OPENDATASOURCE','OPENQUERY','OPENXML',
    'INTO','USE','SET','DECLARE','BEGIN','COMMIT','ROLLBACK','SAVE','TRAN','TRANSACTION',
    'WAITFOR','UPDATETEXT','WRITETEXT','READTEXT','ENABLE','DISABLE','GO'
)

function Assert-ReadOnlySql {
    <#
      Throws unless $Sql is exactly one SELECT (or CTE + SELECT) statement with no
      state-changing keyword. Comments, string literals and [bracketed identifiers]
      are neutralised before checking so they cannot hide or fake keywords.
    #>
    param([Parameter(Mandatory)][string]$Sql)

    $clean = [regex]::Replace($Sql, '/\*[\s\S]*?\*/', ' ')
    $clean = [regex]::Replace($clean, '--[^\r\n]*', ' ')
    $clean = [regex]::Replace($clean, "N?'(?:[^']|'')*'", ' 0 ')
    $clean = [regex]::Replace($clean, '\[(?:[^\]]|\]\])*\]', '[x]')
    $clean = [regex]::Replace($clean, '"(?:[^"]|"")*"', '[x]')

    if ($clean -match "'" ) { throw 'READ-ONLY GUARD: unbalanced quote in query.' }
    if ($clean.Contains('/*')) { throw 'READ-ONLY GUARD: unterminated comment in query.' }

    $trimmed = $clean.Trim().TrimEnd(';').Trim()
    if ($trimmed.Length -eq 0) { throw 'READ-ONLY GUARD: empty query.' }
    if ($trimmed.Contains(';')) { throw 'READ-ONLY GUARD: only a single statement is allowed.' }
    if ($trimmed -notmatch '^(?i)(SELECT|WITH)\b') {
        throw 'READ-ONLY GUARD: query must start with SELECT or WITH.'
    }
    foreach ($kw in $script:ForbiddenKeywords) {
        if ($trimmed -match ('(?i)(?<![A-Za-z0-9_@#$])' + [regex]::Escape($kw) + '(?![A-Za-z0-9_@#$])')) {
            throw "READ-ONLY GUARD: keyword '$kw' is not allowed. This tool only reads."
        }
    }
    return $true
}

function New-ConnectionInfo {
    param(
        [Parameter(Mandatory)][string]$Server,
        [ValidateSet('Windows','SQL')][string]$Auth = 'Windows',
        [string]$User,
        [System.Security.SecureString]$Password,
        [bool]$Encrypt = $false,
        [bool]$TrustServerCertificate = $true,
        [bool]$ReadOnlyIntent = $false,
        [int]$CommandTimeout = 120
    )
    [pscustomobject]@{
        Server = $Server.Trim(); Auth = $Auth; User = $User; Password = $Password
        Encrypt = $Encrypt; TrustServerCertificate = $TrustServerCertificate
        ReadOnlyIntent = $ReadOnlyIntent; CommandTimeout = $CommandTimeout
    }
}

function New-SqlConnection {
    param([Parameter(Mandatory)]$ConnInfo, [string]$Database = 'master')
    $b = New-Object System.Data.SqlClient.SqlConnectionStringBuilder
    $b['Data Source']      = $ConnInfo.Server
    $b['Initial Catalog']  = $Database
    $b['Application Name'] = "$($script:AppName) (read-only)"
    $b['Connect Timeout']  = 15
    $b['Encrypt']          = [bool]$ConnInfo.Encrypt
    $b['TrustServerCertificate'] = [bool]$ConnInfo.TrustServerCertificate
    if ($ConnInfo.ReadOnlyIntent) { $b['ApplicationIntent'] = 'ReadOnly' }
    if ($ConnInfo.Auth -eq 'Windows') {
        $b['Integrated Security'] = $true
        return New-Object System.Data.SqlClient.SqlConnection ($b.ConnectionString)
    }
    $secPwd = $ConnInfo.Password.Copy()
    $secPwd.MakeReadOnly()
    $cred = New-Object System.Data.SqlClient.SqlCredential ($ConnInfo.User, $secPwd)
    return New-Object System.Data.SqlClient.SqlConnection ($b.ConnectionString, $cred)
}

function Invoke-ReadOnlyQuery {
    <#
      The ONLY function in this tool that talks to SQL Server.
      Validates the text, runs it inside a transaction and always rolls back.
    #>
    param(
        [Parameter(Mandatory)]$ConnInfo,
        [string]$Database = 'master',
        [Parameter(Mandatory)][string]$Sql,
        [hashtable]$Parameters = @{}
    )
    [void](Assert-ReadOnlySql -Sql $Sql)

    $conn = New-SqlConnection -ConnInfo $ConnInfo -Database $Database
    $tx = $null
    try {
        $conn.Open()
        $tx = $conn.BeginTransaction([System.Data.IsolationLevel]::ReadCommitted)
        $cmd = $conn.CreateCommand()
        $cmd.Transaction    = $tx
        $cmd.CommandText    = $Sql
        $cmd.CommandType    = [System.Data.CommandType]::Text
        $cmd.CommandTimeout = $ConnInfo.CommandTimeout
        foreach ($k in $Parameters.Keys) {
            $v = $Parameters[$k]
            if ($null -eq $v) { $v = [System.DBNull]::Value }
            $p = $cmd.Parameters.Add('@' + $k.TrimStart('@'), [System.Data.SqlDbType]::NVarChar, 4000)
            $p.Value = $v
        }
        $da = New-Object System.Data.SqlClient.SqlDataAdapter ($cmd)
        $dt = New-Object System.Data.DataTable
        [void]$da.Fill($dt)
        return ,$dt
    }
    finally {
        if ($tx) { try { $tx.Rollback() } catch { } }
        $conn.Dispose()
    }
}

#endregion

#region ---------------------------------------------------------------- Catalog queries (all SELECT only)

$script:Sql = [ordered]@{}

$script:Sql.ServerInfo = @"
SELECT CONVERT(nvarchar(256), SERVERPROPERTY('ServerName'))     AS ServerName,
       CONVERT(nvarchar(128), SERVERPROPERTY('ProductVersion')) AS ProductVersion,
       CONVERT(nvarchar(256), SERVERPROPERTY('Edition'))        AS Edition,
       IS_SRVROLEMEMBER('sysadmin')                             AS IsSysAdmin,
       HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW ANY DEFINITION')     AS HasViewAnyDefinition,
       SUSER_SNAME()                                            AS ConnectedAs
"@

$script:Sql.Login = @"
SELECT sp.principal_id, sp.name, sp.type, sp.type_desc, sp.is_disabled,
       sp.default_database_name, sp.default_language_name,
       CONVERT(varchar(200), sp.sid, 1) AS sid_hex,
       sl.is_policy_checked, sl.is_expiration_checked
FROM sys.server_principals AS sp
LEFT JOIN sys.sql_logins AS sl ON sl.principal_id = sp.principal_id
WHERE sp.name = @login
"@

$script:Sql.LoginHash = @"
SELECT CONVERT(varchar(512), CAST(LOGINPROPERTY(@login, 'PasswordHash') AS varbinary(256)), 1) AS password_hash
"@

$script:Sql.ServerRoleMembership = @"
SELECT r.name AS role_name, r.is_fixed_role
FROM sys.server_role_members AS m
JOIN sys.server_principals AS r ON r.principal_id = m.role_principal_id
WHERE m.member_principal_id = CONVERT(int, @pid)
"@

$script:Sql.ServerPermissions = @"
SELECT p.class, p.class_desc, p.permission_name, p.state, p.state_desc,
       CASE p.class
            WHEN 100 THEN N'SERVER' COLLATE DATABASE_DEFAULT
            WHEN 101 THEN N'SERVER_PRINCIPAL' COLLATE DATABASE_DEFAULT
            WHEN 105 THEN N'ENDPOINT' COLLATE DATABASE_DEFAULT
            ELSE p.class_desc COLLATE DATABASE_DEFAULT END AS securable_type,
       CAST(NULL AS nvarchar(128)) AS schema_name,
       CASE p.class
            WHEN 100 THEN N'(server)' COLLATE DATABASE_DEFAULT
            WHEN 101 THEN (SELECT x.name FROM sys.server_principals AS x WHERE x.principal_id = p.major_id) COLLATE DATABASE_DEFAULT
            WHEN 105 THEN (SELECT e.name FROM sys.endpoints AS e WHERE e.endpoint_id = p.major_id) COLLATE DATABASE_DEFAULT
            ELSE CONVERT(nvarchar(50), p.major_id) COLLATE DATABASE_DEFAULT END AS securable_name,
       CAST(NULL AS nvarchar(128)) AS column_name,
       CASE p.class WHEN 101 THEN (SELECT x.type FROM sys.server_principals AS x WHERE x.principal_id = p.major_id) END AS securable_subtype
FROM sys.server_permissions AS p
WHERE p.grantee_principal_id = CONVERT(int, @pid)
"@

$script:Sql.ServerInventory = @"
SELECT CONVERT(nvarchar(60), N'SERVER_PRINCIPAL') COLLATE DATABASE_DEFAULT AS kind, CONVERT(nvarchar(256), sp.name) COLLATE DATABASE_DEFAULT AS name, CONVERT(nvarchar(120), sp.type_desc) COLLATE DATABASE_DEFAULT AS type_desc FROM sys.server_principals AS sp
UNION ALL
SELECT N'ENDPOINT' COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(256), e.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(120), e.type_desc) COLLATE DATABASE_DEFAULT FROM sys.endpoints AS e
UNION ALL
SELECT N'DATABASE' COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(256), d.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(120), d.state_desc) COLLATE DATABASE_DEFAULT FROM sys.databases AS d
"@

$script:Sql.Databases = @"
SELECT d.name, d.state_desc, d.is_read_only, HAS_DBACCESS(d.name) AS has_access
FROM sys.databases AS d
WHERE d.name NOT IN (N'tempdb', N'model')
ORDER BY d.name
"@

$script:Sql.DbUserProbe = @"
SELECT COUNT(*) AS n
FROM sys.database_principals AS dp
WHERE CONVERT(varchar(200), dp.sid, 1) = @sidhex OR dp.name = @uname
"@

$script:Sql.DbUser = @"
SELECT TOP (1) dp.principal_id, dp.name, dp.type, dp.type_desc, dp.default_schema_name,
       CONVERT(varchar(200), dp.sid, 1) AS sid_hex, dp.authentication_type_desc,
       (SELECT sp.name FROM sys.server_principals AS sp WHERE sp.sid = dp.sid) AS mapped_login,
       CASE WHEN CONVERT(varchar(200), dp.sid, 1) = @sidhex THEN 1 ELSE 0 END AS sid_matches_login
FROM sys.database_principals AS dp
WHERE dp.type IN ('S','U','G','E','X','C','K')
  AND (CONVERT(varchar(200), dp.sid, 1) = @sidhex OR dp.name = @uname)
ORDER BY CASE WHEN CONVERT(varchar(200), dp.sid, 1) = @sidhex THEN 0 ELSE 1 END
"@

$script:Sql.DbRoleMembership = @"
SELECT r.name AS role_name, r.is_fixed_role, r.principal_id
FROM sys.database_role_members AS m
JOIN sys.database_principals AS r ON r.principal_id = m.role_principal_id
WHERE m.member_principal_id = CONVERT(int, @pid)
"@

$script:Sql.DbPrincipalByName = @"
SELECT dp.principal_id, dp.name, dp.type, dp.is_fixed_role
FROM sys.database_principals AS dp
WHERE dp.name = @name
"@

$script:Sql.DbPermissions = @"
SELECT p.class, p.class_desc, p.permission_name, p.state, p.state_desc,
       CASE p.class
            WHEN 0  THEN N'DATABASE' COLLATE DATABASE_DEFAULT
            WHEN 1  THEN ISNULL(o.type_desc, N'OBJECT') COLLATE DATABASE_DEFAULT
            WHEN 3  THEN N'SCHEMA' COLLATE DATABASE_DEFAULT
            WHEN 4  THEN N'DATABASE_PRINCIPAL' COLLATE DATABASE_DEFAULT
            WHEN 5  THEN N'ASSEMBLY' COLLATE DATABASE_DEFAULT
            WHEN 6  THEN N'TYPE' COLLATE DATABASE_DEFAULT
            WHEN 10 THEN N'XML_SCHEMA_COLLECTION' COLLATE DATABASE_DEFAULT
            WHEN 15 THEN N'MESSAGE_TYPE' COLLATE DATABASE_DEFAULT
            WHEN 16 THEN N'CONTRACT' COLLATE DATABASE_DEFAULT
            WHEN 17 THEN N'SERVICE' COLLATE DATABASE_DEFAULT
            WHEN 18 THEN N'REMOTE_SERVICE_BINDING' COLLATE DATABASE_DEFAULT
            WHEN 19 THEN N'ROUTE' COLLATE DATABASE_DEFAULT
            WHEN 23 THEN N'FULLTEXT_CATALOG' COLLATE DATABASE_DEFAULT
            WHEN 24 THEN N'SYMMETRIC_KEY' COLLATE DATABASE_DEFAULT
            WHEN 25 THEN N'CERTIFICATE' COLLATE DATABASE_DEFAULT
            WHEN 26 THEN N'ASYMMETRIC_KEY' COLLATE DATABASE_DEFAULT
            ELSE p.class_desc COLLATE DATABASE_DEFAULT END AS securable_type,
       CASE p.class
            WHEN 1  THEN OBJECT_SCHEMA_NAME(p.major_id) COLLATE DATABASE_DEFAULT
            WHEN 6  THEN SCHEMA_NAME(t.schema_id) COLLATE DATABASE_DEFAULT
            WHEN 10 THEN SCHEMA_NAME(x.schema_id) END AS schema_name, COLLATE DATABASE_DEFAULT
       CASE p.class
            WHEN 0  THEN DB_NAME() COLLATE DATABASE_DEFAULT
            WHEN 1  THEN OBJECT_NAME(p.major_id) COLLATE DATABASE_DEFAULT
            WHEN 3  THEN SCHEMA_NAME(p.major_id) COLLATE DATABASE_DEFAULT
            WHEN 4  THEN USER_NAME(p.major_id) COLLATE DATABASE_DEFAULT
            WHEN 5  THEN (SELECT a.name FROM sys.assemblies AS a WHERE a.assembly_id = p.major_id) COLLATE DATABASE_DEFAULT
            WHEN 6  THEN t.name COLLATE DATABASE_DEFAULT
            WHEN 10 THEN x.name COLLATE DATABASE_DEFAULT
            WHEN 15 THEN (SELECT s.name FROM sys.service_message_types AS s WHERE s.message_type_id = p.major_id) COLLATE DATABASE_DEFAULT
            WHEN 16 THEN (SELECT s.name FROM sys.service_contracts AS s WHERE s.service_contract_id = p.major_id) COLLATE DATABASE_DEFAULT
            WHEN 17 THEN (SELECT s.name FROM sys.services AS s WHERE s.service_id = p.major_id) COLLATE DATABASE_DEFAULT
            WHEN 18 THEN (SELECT s.name FROM sys.remote_service_bindings AS s WHERE s.remote_service_binding_id = p.major_id) COLLATE DATABASE_DEFAULT
            WHEN 19 THEN (SELECT s.name FROM sys.routes AS s WHERE s.route_id = p.major_id) COLLATE DATABASE_DEFAULT
            WHEN 23 THEN (SELECT s.name FROM sys.fulltext_catalogs AS s WHERE s.fulltext_catalog_id = p.major_id) COLLATE DATABASE_DEFAULT
            WHEN 24 THEN (SELECT s.name FROM sys.symmetric_keys AS s WHERE s.symmetric_key_id = p.major_id) COLLATE DATABASE_DEFAULT
            WHEN 25 THEN (SELECT s.name FROM sys.certificates AS s WHERE s.certificate_id = p.major_id) COLLATE DATABASE_DEFAULT
            WHEN 26 THEN (SELECT s.name FROM sys.asymmetric_keys AS s WHERE s.asymmetric_key_id = p.major_id) COLLATE DATABASE_DEFAULT
            ELSE CONVERT(nvarchar(50), p.major_id) COLLATE DATABASE_DEFAULT END AS securable_name,
       CASE WHEN p.class = 1 AND p.minor_id > 0 THEN COL_NAME(p.major_id, p.minor_id) END AS column_name,
       CASE WHEN p.class = 4 THEN (SELECT d.type FROM sys.database_principals AS d WHERE d.principal_id = p.major_id) END AS securable_subtype
FROM sys.database_permissions AS p
LEFT JOIN sys.objects AS o ON p.class = 1 AND o.object_id = p.major_id
LEFT JOIN sys.types AS t ON p.class = 6 AND t.user_type_id = p.major_id
LEFT JOIN sys.xml_schema_collections AS x ON p.class = 10 AND x.xml_collection_id = p.major_id
WHERE p.grantee_principal_id = CONVERT(int, @pid)
"@

$script:Sql.DbInventory = @"
SELECT CONVERT(nvarchar(60), N'OBJECT') COLLATE DATABASE_DEFAULT AS kind, CONVERT(nvarchar(128), SCHEMA_NAME(o.schema_id)) COLLATE DATABASE_DEFAULT AS schema_name, CONVERT(nvarchar(256), o.name) COLLATE DATABASE_DEFAULT AS name, CONVERT(nvarchar(120), o.type_desc) COLLATE DATABASE_DEFAULT AS type_desc FROM sys.objects AS o WHERE o.parent_object_id = 0
UNION ALL SELECT CONVERT(nvarchar(60), N'SCHEMA') COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(128), NULL) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(256), s.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(120), N'SCHEMA') COLLATE DATABASE_DEFAULT FROM sys.schemas AS s
UNION ALL SELECT CONVERT(nvarchar(60), N'TYPE') COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(128), SCHEMA_NAME(t.schema_id)) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(256), t.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(120), N'TYPE') COLLATE DATABASE_DEFAULT FROM sys.types AS t WHERE t.is_user_defined = 1
UNION ALL SELECT CONVERT(nvarchar(60), N'XML_SCHEMA_COLLECTION') COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(128), SCHEMA_NAME(x.schema_id)) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(256), x.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(120), N'XML_SCHEMA_COLLECTION') COLLATE DATABASE_DEFAULT FROM sys.xml_schema_collections AS x
UNION ALL SELECT CONVERT(nvarchar(60), N'DATABASE_PRINCIPAL') COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(128), NULL) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(256), dp.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(120), dp.type_desc) COLLATE DATABASE_DEFAULT FROM sys.database_principals AS dp
UNION ALL SELECT CONVERT(nvarchar(60), N'ASSEMBLY') COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(128), NULL) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(256), a.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(120), N'ASSEMBLY') COLLATE DATABASE_DEFAULT FROM sys.assemblies AS a
UNION ALL SELECT CONVERT(nvarchar(60), N'CERTIFICATE') COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(128), NULL) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(256), c.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(120), N'CERTIFICATE') COLLATE DATABASE_DEFAULT FROM sys.certificates AS c
UNION ALL SELECT CONVERT(nvarchar(60), N'ASYMMETRIC_KEY') COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(128), NULL) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(256), k.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(120), N'ASYMMETRIC_KEY') COLLATE DATABASE_DEFAULT FROM sys.asymmetric_keys AS k
UNION ALL SELECT CONVERT(nvarchar(60), N'SYMMETRIC_KEY') COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(128), NULL) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(256), k.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(120), N'SYMMETRIC_KEY') COLLATE DATABASE_DEFAULT FROM sys.symmetric_keys AS k
UNION ALL SELECT CONVERT(nvarchar(60), N'SERVICE') COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(128), NULL) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(256), s.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(120), N'SERVICE') COLLATE DATABASE_DEFAULT FROM sys.services AS s
UNION ALL SELECT CONVERT(nvarchar(60), N'CONTRACT') COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(128), NULL) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(256), c.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(120), N'CONTRACT') COLLATE DATABASE_DEFAULT FROM sys.service_contracts AS c
UNION ALL SELECT CONVERT(nvarchar(60), N'MESSAGE_TYPE') COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(128), NULL) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(256), m.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(120), N'MESSAGE_TYPE') COLLATE DATABASE_DEFAULT FROM sys.service_message_types AS m
UNION ALL SELECT CONVERT(nvarchar(60), N'ROUTE') COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(128), NULL) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(256), r.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(120), N'ROUTE') COLLATE DATABASE_DEFAULT FROM sys.routes AS r
UNION ALL SELECT CONVERT(nvarchar(60), N'REMOTE_SERVICE_BINDING') COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(128), NULL) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(256), b.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(120), N'REMOTE_SERVICE_BINDING') COLLATE DATABASE_DEFAULT FROM sys.remote_service_bindings AS b
UNION ALL SELECT CONVERT(nvarchar(60), N'FULLTEXT_CATALOG') COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(128), NULL) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(256), f.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(120), N'FULLTEXT_CATALOG') COLLATE DATABASE_DEFAULT FROM sys.fulltext_catalogs AS f
"@

$script:Sql.SsisPermissions = @"
SELECT p.object_type, p.permission_type, p.is_deny,
       CASE p.object_type WHEN 1 THEN f.name WHEN 2 THEN pf.name WHEN 4 THEN ef.name END AS folder_name,
       CASE p.object_type WHEN 2 THEN pr.name WHEN 4 THEN e.name END AS object_name
FROM catalog.explicit_object_permissions AS p
LEFT JOIN catalog.folders      AS f  ON p.object_type = 1 AND f.folder_id = p.object_id
LEFT JOIN catalog.projects     AS pr ON p.object_type = 2 AND pr.project_id = p.object_id
LEFT JOIN catalog.folders      AS pf ON pf.folder_id = pr.folder_id
LEFT JOIN catalog.environments AS e  ON p.object_type = 4 AND e.environment_id = p.object_id
LEFT JOIN catalog.folders      AS ef ON ef.folder_id = e.folder_id
WHERE p.principal_id = CONVERT(int, @pid) AND p.object_type IN (1, 2, 4)
"@

$script:Sql.SsisInventory = @"
SELECT 1 AS object_type, CONVERT(nvarchar(128), f.name) COLLATE DATABASE_DEFAULT AS folder_name, CONVERT(nvarchar(128), NULL) COLLATE DATABASE_DEFAULT AS object_name FROM catalog.folders AS f
UNION ALL SELECT 2, CONVERT(nvarchar(128), f.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(128), p.name) COLLATE DATABASE_DEFAULT FROM catalog.projects AS p JOIN catalog.folders AS f ON f.folder_id = p.folder_id
UNION ALL SELECT 4, CONVERT(nvarchar(128), f.name) COLLATE DATABASE_DEFAULT, CONVERT(nvarchar(128), e.name) COLLATE DATABASE_DEFAULT FROM catalog.environments AS e JOIN catalog.folders AS f ON f.folder_id = e.folder_id
"@

#endregion

#region ---------------------------------------------------------------- Data collection

function Get-ObjectCategory {
    param([string]$SecurableType)
    switch -Regex ($SecurableType) {
        'STORED_PROCEDURE'          { return 'Procedure' }
        'FUNCTION'                  { return 'Function' }
        '^(USER_TABLE|SYSTEM_TABLE|INTERNAL_TABLE)$' { return 'Table' }
        '^VIEW$'                    { return 'View' }
        '^SYNONYM$'                 { return 'Synonym' }
        '^SEQUENCE_OBJECT$'         { return 'Sequence' }
        '^SERVICE_QUEUE$'           { return 'Queue' }
        '^DATABASE$'                { return 'Database' }
        '^SCHEMA$'                  { return 'Schema' }
        '^SERVER$'                  { return 'Server' }
        '^SERVER_PRINCIPAL$'        { return 'Login/Server role' }
        '^DATABASE_PRINCIPAL$'      { return 'User/Role' }
        '^TYPE$'                    { return 'Type' }
        default                     { return ($SecurableType -replace '_', ' ').ToLowerInvariant() }
    }
}

function ConvertTo-PermObject {
    param($Row)
    $cls    = [int](ConvertFrom-DbValue $Row.class)
    $schema = ConvertFrom-DbValue $Row.schema_name
    $name   = ConvertFrom-DbValue $Row.securable_name
    $col    = ConvertFrom-DbValue $Row.column_name
    $perm   = [string](ConvertFrom-DbValue $Row.permission_name)
    $display = if ($schema) { "$schema.$name" } else { "$name" }
    if ($col) { $display = "$display ($col)" }
    $key = ('{0}|{1}|{2}|{3}|{4}' -f $cls, $schema, $name, $col, $perm).ToLowerInvariant()
    [pscustomobject]@{
        Class        = $cls
        ClassDesc    = [string](ConvertFrom-DbValue $Row.class_desc)
        Permission   = $perm
        StateDesc    = [string](ConvertFrom-DbValue $Row.state_desc)
        SecType      = [string](ConvertFrom-DbValue $Row.securable_type)
        Schema       = $schema
        Name         = $name
        Column       = $col
        SubType      = [string](ConvertFrom-DbValue $Row.securable_subtype)
        Display      = $display
        Key          = $key
    }
}

function Get-ServerSnapshot {
    param([Parameter(Mandatory)]$ConnInfo, [Parameter(Mandatory)][string]$LoginName, [bool]$IncludeHash = $false)

    $info = (Invoke-ReadOnlyQuery -ConnInfo $ConnInfo -Sql $script:Sql.ServerInfo).Rows[0]
    $snap = [ordered]@{
        Input          = $ConnInfo.Server
        ServerName     = [string]$info.ServerName
        Version        = [string]$info.ProductVersion
        Edition        = [string]$info.Edition
        ConnectedAs    = [string]$info.ConnectedAs
        IsSysAdmin     = ([int](ConvertFrom-DbValue $info.IsSysAdmin) -eq 1)
        HasViewAnyDef  = ([int](ConvertFrom-DbValue $info.HasViewAnyDefinition) -eq 1)
        Login          = $null
        ServerRoles    = @()
        ServerPerms    = @()
        Inventory      = @{}
    }

    $inv = @{}
    foreach ($r in (Invoke-ReadOnlyQuery -ConnInfo $ConnInfo -Sql $script:Sql.ServerInventory).Rows) {
        $inv[("{0}|{1}" -f $r.kind, $r.name).ToLowerInvariant()] = [string]$r.type_desc
    }
    $snap.Inventory = $inv

    $lt = Invoke-ReadOnlyQuery -ConnInfo $ConnInfo -Sql $script:Sql.Login -Parameters @{ login = $LoginName }
    if ($lt.Rows.Count -gt 0) {
        $r = $lt.Rows[0]
        $login = [pscustomobject]@{
            PrincipalId       = [int]$r.principal_id
            Name              = [string]$r.name
            Type              = ([string]$r.type).Trim()
            TypeDesc          = [string]$r.type_desc
            IsDisabled        = [bool]$r.is_disabled
            DefaultDatabase   = [string](ConvertFrom-DbValue $r.default_database_name)
            DefaultLanguage   = [string](ConvertFrom-DbValue $r.default_language_name)
            SidHex            = [string]$r.sid_hex
            PolicyChecked     = ConvertFrom-DbValue $r.is_policy_checked
            ExpirationChecked = ConvertFrom-DbValue $r.is_expiration_checked
            PasswordHash      = $null
        }
        if ($IncludeHash -and $login.Type -eq 'S') {
            try {
                $h = Invoke-ReadOnlyQuery -ConnInfo $ConnInfo -Sql $script:Sql.LoginHash -Parameters @{ login = $LoginName }
                $login.PasswordHash = [string](ConvertFrom-DbValue $h.Rows[0].password_hash)
            } catch { }
        }
        $snap.Login = $login
        $snap.ServerRoles = @(
            foreach ($rr in (Invoke-ReadOnlyQuery -ConnInfo $ConnInfo -Sql $script:Sql.ServerRoleMembership -Parameters @{ pid = $login.PrincipalId }).Rows) {
                [pscustomobject]@{ Name = [string]$rr.role_name; IsFixed = [bool]$rr.is_fixed_role }
            })
        $snap.ServerPerms = @(
            foreach ($pr in (Invoke-ReadOnlyQuery -ConnInfo $ConnInfo -Sql $script:Sql.ServerPermissions -Parameters @{ pid = $login.PrincipalId }).Rows) {
                ConvertTo-PermObject $pr
            })
    }
    return [pscustomobject]$snap
}

function Get-DatabaseList {
    param([Parameter(Mandatory)]$ConnInfo)
    @(foreach ($r in (Invoke-ReadOnlyQuery -ConnInfo $ConnInfo -Sql $script:Sql.Databases).Rows) {
        [pscustomobject]@{
            Name      = [string]$r.name
            State     = [string]$r.state_desc
            ReadOnly  = [bool]$r.is_read_only
            HasAccess = ([int](ConvertFrom-DbValue $r.has_access) -eq 1)
        }
    })
}

function Test-DbHasUser {
    param($ConnInfo, [string]$Database, [string]$SidHex, [string]$UserName)
    try {
        $t = Invoke-ReadOnlyQuery -ConnInfo $ConnInfo -Database $Database -Sql $script:Sql.DbUserProbe -Parameters @{ sidhex = $SidHex; uname = $UserName }
        return ([int]$t.Rows[0].n -gt 0)
    } catch { return $false }
}

function Get-DbPermsForPrincipal {
    param($ConnInfo, [string]$Database, [int]$PrincipalId)
    @(foreach ($r in (Invoke-ReadOnlyQuery -ConnInfo $ConnInfo -Database $Database -Sql $script:Sql.DbPermissions -Parameters @{ pid = $PrincipalId }).Rows) {
        ConvertTo-PermObject $r
    })
}

function Get-DbSnapshot {
    <#
      Collects everything about one user in one database.
      -RoleNames : user-defined roles whose permissions should also be collected
                   (from this user's memberships and/or the other server's memberships).
    #>
    param(
        [Parameter(Mandatory)]$ConnInfo,
        [Parameter(Mandatory)][string]$Database,
        [string]$LoginSidHex,
        [string]$UserName,
        [string[]]$ExtraRoleNames = @(),
        [bool]$IncludeRolePerms = $true,
        [bool]$IncludeSsis = $false
    )
    $snap = [ordered]@{
        Database = $Database; Exists = $false; Error = $null
        User = $null; Roles = @(); Perms = @(); RolePerms = @{}; Inventory = @{}
        SsisPerms = @(); SsisInventory = @{}
    }
    try {
        $ut = Invoke-ReadOnlyQuery -ConnInfo $ConnInfo -Database $Database -Sql $script:Sql.DbUser -Parameters @{ sidhex = $LoginSidHex; uname = $UserName }
    } catch {
        $snap.Error = $_.Exception.Message
        return [pscustomobject]$snap
    }
    $snap.Exists = $true

    $inv = @{}
    foreach ($r in (Invoke-ReadOnlyQuery -ConnInfo $ConnInfo -Database $Database -Sql $script:Sql.DbInventory).Rows) {
        $k = ("{0}|{1}|{2}" -f $r.kind, (ConvertFrom-DbValue $r.schema_name), $r.name).ToLowerInvariant()
        $inv[$k] = [string]$r.type_desc
    }
    $snap.Inventory = $inv

    $roleNames = New-Object System.Collections.Generic.List[string]
    foreach ($n in $ExtraRoleNames) { if ($n -and -not $roleNames.Contains($n)) { $roleNames.Add($n) } }

    if ($ut.Rows.Count -gt 0) {
        $r = $ut.Rows[0]
        $user = [pscustomobject]@{
            PrincipalId     = [int]$r.principal_id
            Name            = [string]$r.name
            Type            = ([string]$r.type).Trim()
            TypeDesc        = [string]$r.type_desc
            DefaultSchema   = [string](ConvertFrom-DbValue $r.default_schema_name)
            SidHex          = [string](ConvertFrom-DbValue $r.sid_hex)
            AuthType        = [string](ConvertFrom-DbValue $r.authentication_type_desc)
            MappedLogin     = [string](ConvertFrom-DbValue $r.mapped_login)
            SidMatchesLogin = ([int]$r.sid_matches_login -eq 1)
        }
        $snap.User = $user
        $snap.Roles = @(
            foreach ($rr in (Invoke-ReadOnlyQuery -ConnInfo $ConnInfo -Database $Database -Sql $script:Sql.DbRoleMembership -Parameters @{ pid = $user.PrincipalId }).Rows) {
                [pscustomobject]@{ Name = [string]$rr.role_name; IsFixed = [bool]$rr.is_fixed_role; PrincipalId = [int]$rr.principal_id }
            })
        $snap.Perms = Get-DbPermsForPrincipal -ConnInfo $ConnInfo -Database $Database -PrincipalId $user.PrincipalId
        foreach ($role in $snap.Roles) {
            if (-not $role.IsFixed -and -not $roleNames.Contains($role.Name)) { $roleNames.Add($role.Name) }
        }
    }

    if ($IncludeRolePerms) {
        foreach ($rn in $roleNames) {
            $pt = Invoke-ReadOnlyQuery -ConnInfo $ConnInfo -Database $Database -Sql $script:Sql.DbPrincipalByName -Parameters @{ name = $rn }
            if ($pt.Rows.Count -gt 0 -and ([string]$pt.Rows[0].type).Trim() -eq 'R' -and -not [bool]$pt.Rows[0].is_fixed_role) {
                $snap.RolePerms[$rn] = Get-DbPermsForPrincipal -ConnInfo $ConnInfo -Database $Database -PrincipalId ([int]$pt.Rows[0].principal_id)
            }
        }
    }

    if ($IncludeSsis -and $Database -ieq 'SSISDB') {
        try {
            $ssInv = @{}
            foreach ($r in (Invoke-ReadOnlyQuery -ConnInfo $ConnInfo -Database $Database -Sql $script:Sql.SsisInventory).Rows) {
                $ssInv[("{0}|{1}|{2}" -f $r.object_type, $r.folder_name, (ConvertFrom-DbValue $r.object_name)).ToLowerInvariant()] = $true
            }
            $snap.SsisInventory = $ssInv
            if ($snap.User) {
                $snap.SsisPerms = @(
                    foreach ($r in (Invoke-ReadOnlyQuery -ConnInfo $ConnInfo -Database $Database -Sql $script:Sql.SsisPermissions -Parameters @{ pid = $snap.User.PrincipalId }).Rows) {
                        $ot = [int]$r.object_type; $pt = [int]$r.permission_type; $deny = [bool]$r.is_deny
                        $fn = [string](ConvertFrom-DbValue $r.folder_name); $on = [string](ConvertFrom-DbValue $r.object_name)
                        [pscustomobject]@{
                            ObjectType = $ot; PermissionType = $pt; IsDeny = $deny
                            Folder = $fn; ObjectName = $on
                            Key = ("{0}|{1}|{2}|{3}" -f $ot, $fn, $on, $pt).ToLowerInvariant()
                        }
                    })
            }
        } catch {
            $snap.Error = "SSISDB catalog read failed: $($_.Exception.Message)"
        }
    }
    return [pscustomobject]$snap
}

#endregion

#region ---------------------------------------------------------------- T-SQL generation helpers

function Get-SecurableClause {
    <# Returns the "ON ..." part for GRANT/DENY/REVOKE, or '' for database/server-wide permissions. #>
    param([Parameter(Mandatory)]$Perm, [ValidateSet('Server','Database')][string]$Scope = 'Database')
    $q = { param($n) Get-QuotedName $n }
    if ($Scope -eq 'Server') {
        switch ($Perm.Class) {
            100 { return '' }
            101 { if ($Perm.SubType -eq 'R') { return "ON SERVER ROLE::$(& $q $Perm.Name)" } else { return "ON LOGIN::$(& $q $Perm.Name)" } }
            105 { return "ON ENDPOINT::$(& $q $Perm.Name)" }
            default { return $null }
        }
    }
    switch ($Perm.Class) {
        0  { return '' }
        1  {
            $s = "ON OBJECT::$(& $q $Perm.Schema).$(& $q $Perm.Name)"
            if ($Perm.Column) { $s += " ($(& $q $Perm.Column))" }
            return $s
        }
        3  { return "ON SCHEMA::$(& $q $Perm.Name)" }
        4  {
            switch ($Perm.SubType) {
                'R' { return "ON ROLE::$(& $q $Perm.Name)" }
                'A' { return "ON APPLICATION ROLE::$(& $q $Perm.Name)" }
                default { return "ON USER::$(& $q $Perm.Name)" }
            }
        }
        5  { return "ON ASSEMBLY::$(& $q $Perm.Name)" }
        6  { return "ON TYPE::$(& $q $Perm.Schema).$(& $q $Perm.Name)" }
        10 { return "ON XML SCHEMA COLLECTION::$(& $q $Perm.Schema).$(& $q $Perm.Name)" }
        15 { return "ON MESSAGE TYPE::$(& $q $Perm.Name)" }
        16 { return "ON CONTRACT::$(& $q $Perm.Name)" }
        17 { return "ON SERVICE::$(& $q $Perm.Name)" }
        18 { return "ON REMOTE SERVICE BINDING::$(& $q $Perm.Name)" }
        19 { return "ON ROUTE::$(& $q $Perm.Name)" }
        23 { return "ON FULLTEXT CATALOG::$(& $q $Perm.Name)" }
        24 { return "ON SYMMETRIC KEY::$(& $q $Perm.Name)" }
        25 { return "ON CERTIFICATE::$(& $q $Perm.Name)" }
        26 { return "ON ASYMMETRIC KEY::$(& $q $Perm.Name)" }
        default { return $null }
    }
}

function Join-Sql { param([string[]]$Parts) (($Parts | Where-Object { $_ }) -join ' ') }

function Get-PermStatement {
    param([string]$StateDesc, [string]$Permission, [string]$OnClause, [string]$Grantee)
    $g = Get-QuotedName $Grantee
    switch ($StateDesc) {
        'GRANT'                   { return (Join-Sql @('GRANT', $Permission, $OnClause, 'TO', $g)) + ';' }
        'GRANT_WITH_GRANT_OPTION' { return (Join-Sql @('GRANT', $Permission, $OnClause, 'TO', $g, 'WITH GRANT OPTION')) + ';' }
        'DENY'                    { return (Join-Sql @('DENY',  $Permission, $OnClause, 'TO', $g)) + ';' }
        default                   { return "-- unsupported state $StateDesc for $Permission" }
    }
}

function Get-RevokeStatement {
    param([string]$StateDesc, [string]$Permission, [string]$OnClause, [string]$Grantee)
    $g = Get-QuotedName $Grantee
    $s = Join-Sql @('REVOKE', $Permission, $OnClause, 'FROM', $g)
    if ($StateDesc -eq 'GRANT_WITH_GRANT_OPTION') { $s += ' CASCADE' }
    return $s + ';'
}

function Get-StateShort {
    param([string]$StateDesc)
    switch ($StateDesc) { 'GRANT' { 'GRANT' } 'GRANT_WITH_GRANT_OPTION' { 'GRANT w/ GRANT OPTION' } 'DENY' { 'DENY' } default { $StateDesc } }
}

function ConvertTo-CommentedSql {
    param([string]$Text)
    (($Text -split "`r?`n") | ForEach-Object { "-- $_" }) -join "`r`n"
}

function Add-ObjectGuard {
    <# Wraps an object/column grant so it is skipped with a message if the object is missing at run time. #>
    param($Perm, [string]$Statement, [string]$Database)
    $obj = "$(Get-QuotedName $Perm.Schema).$(Get-QuotedName $Perm.Name)"
    if ($Perm.Column) {
        $cond = "COL_LENGTH($(Get-SqlLiteral $obj), $(Get-SqlLiteral $Perm.Column)) IS NOT NULL"
        $what = "$obj column $(Get-QuotedName $Perm.Column)"
    } else {
        $cond = "OBJECT_ID($(Get-SqlLiteral $obj)) IS NOT NULL"
        $what = $obj
    }
    $msg = Get-SqlLiteral ("SKIPPED: $what not found in database [$Database].")
    return "IF $cond`r`n    $Statement`r`nELSE`r`n    PRINT $msg;"
}

function Test-SecurableExists {
    <# Checks the target inventory. Returns @{ Exists; TargetType; Note } #>
    param($Perm, [hashtable]$Inventory, [ValidateSet('Server','Database')][string]$Scope = 'Database', [string]$Where)
    if ($null -eq $Inventory -or $Inventory.Count -eq 0) { return @{ Exists = $true; TargetType = $null; Note = $null } }
    $k = $null
    if ($Scope -eq 'Server') {
        switch ($Perm.Class) {
            101 { $k = "SERVER_PRINCIPAL|$($Perm.Name)" }
            105 { $k = "ENDPOINT|$($Perm.Name)" }
            default { return @{ Exists = $true; TargetType = $null; Note = $null } }
        }
    } else {
        switch ($Perm.Class) {
            0  { return @{ Exists = $true; TargetType = 'DATABASE'; Note = $null } }
            1  { $k = "OBJECT|$($Perm.Schema)|$($Perm.Name)" }
            3  { $k = "SCHEMA||$($Perm.Name)" }
            4  { $k = "DATABASE_PRINCIPAL||$($Perm.Name)" }
            6  { $k = "TYPE|$($Perm.Schema)|$($Perm.Name)" }
            10 { $k = "XML_SCHEMA_COLLECTION|$($Perm.Schema)|$($Perm.Name)" }
            default { $k = "$($Perm.SecType)||$($Perm.Name)" }
        }
    }
    $k = $k.ToLowerInvariant()
    if ($Inventory.ContainsKey($k)) {
        $tt = $Inventory[$k]
        $note = $null
        if ($Perm.Class -eq 1 -and $tt -and $Perm.SecType -and $tt -ne $Perm.SecType) {
            $note = "Exists in target as $tt but is $($Perm.SecType) in reference."
        }
        return @{ Exists = $true; TargetType = $tt; Note = $note }
    }
    $cat = Get-ObjectCategory $Perm.SecType
    return @{ Exists = $false; TargetType = $null; Note = "$cat $($Perm.Display) ($($Perm.SecType)) DOES NOT EXIST in target $Where. Deploy/create it first, then grant." }
}

#endregion

#region ---------------------------------------------------------------- Comparison

$script:StatusMatch   = 'Match'
$script:StatusMissing = 'Missing in Target'
$script:StatusExtra   = 'Extra in Target'
$script:StatusDiffers = 'State Differs'
$script:StatusBlocked = 'BLOCKED - Missing in Target'
$script:StatusInfo    = 'Info'

function New-ResultRow {
    param(
        [string]$Status, [string]$Scope, [string]$Database = '', [string]$Grantee = '',
        [string]$Category = '', [string]$SecurableType = '', [string]$Securable = '',
        [string]$Permission = '', [string]$Reference = '', [string]$Target = '', [string]$Note = '',
        [int]$Phase = 50, [string]$Script = '', [bool]$Commented = $false
    )
    [pscustomobject]@{
        Status = $Status; Scope = $Scope; Database = $Database; Grantee = $Grantee
        Category = $Category; SecurableType = $SecurableType; Securable = $Securable
        Permission = $Permission; Reference = $Reference; Target = $Target; Note = $Note
        Phase = $Phase; Script = $Script; Commented = $Commented
    }
}

function Compare-PermissionSet {
    <#
      Compares two lists of permission objects for one grantee.
      Pure function: no database access.
    #>
    param(
        [object[]]$RefPerms = @(), [object[]]$TgtPerms = @(),
        [ValidateSet('Server','Database')][string]$Scope = 'Database',
        [string]$Database = '', [string]$TargetGrantee, [string]$GranteeLabel,
        [hashtable]$TargetInventory, [string]$TargetWhere,
        [bool]$GranteeAvailable = $true, [string]$GranteeBlockedReason = '',
        [bool]$IncludeRevokes = $true, [int]$Phase = 30
    )
    $rows = New-Object System.Collections.Generic.List[object]
    $refMap = @{}; foreach ($p in @($RefPerms)) { if ($p) { $refMap[$p.Key] = $p } }
    $tgtMap = @{}; foreach ($p in @($TgtPerms)) { if ($p) { $tgtMap[$p.Key] = $p } }
    $keys = @($refMap.Keys) + @($tgtMap.Keys) | Sort-Object -Unique

    foreach ($k in $keys) {
        $r = $refMap[$k]; $t = $tgtMap[$k]
        $p = if ($r) { $r } else { $t }
        $cat = Get-ObjectCategory $p.SecType
        $on = Get-SecurableClause -Perm $p -Scope $Scope
        $base = @{
            Scope = $Scope; Database = $Database; Grantee = $GranteeLabel; Category = $cat
            SecurableType = $p.SecType; Securable = $p.Display; Permission = $p.Permission
            Reference = $(if ($r) { Get-StateShort $r.StateDesc } else { '-' })
            Target    = $(if ($t) { Get-StateShort $t.StateDesc } else { '-' })
            Phase = $Phase
        }
        $label = "$cat $($p.Display) : $($p.Permission)"

        if ($r -and $t) {
            if ($r.StateDesc -eq $t.StateDesc) {
                $rows.Add((New-ResultRow -Status $script:StatusMatch @base)); continue
            }
            if ($null -eq $on) {
                $rows.Add((New-ResultRow -Status $script:StatusDiffers @base -Note "Securable class $($p.ClassDesc) is not scripted by this tool - fix manually.")); continue
            }
            if ($r.StateDesc -eq 'GRANT' -and $t.StateDesc -eq 'GRANT_WITH_GRANT_OPTION') {
                $stmt = (Join-Sql @('REVOKE GRANT OPTION FOR', $p.Permission, $on, 'FROM', (Get-QuotedName $TargetGrantee), 'CASCADE')) + ';'
                $note = 'Target has WITH GRANT OPTION, reference does not. CASCADE also revokes what this principal granted to others - review.'
                $sqlText = "-- [$($script:StatusDiffers)] $label  (ref: GRANT, target: GRANT WITH GRANT OPTION)`r`n" + (ConvertTo-CommentedSql $stmt)
                $rows.Add((New-ResultRow -Status $script:StatusDiffers @base -Note $note -Script $sqlText -Commented $true)); continue
            }
            $stmt = Get-PermStatement -StateDesc $r.StateDesc -Permission $p.Permission -OnClause $on -Grantee $TargetGrantee
            if ($Scope -eq 'Database' -and $p.Class -eq 1) { $stmt = Add-ObjectGuard -Perm $p -Statement $stmt -Database $Database }
            $sqlText = "-- [$($script:StatusDiffers)] $label  (ref: $(Get-StateShort $r.StateDesc), target: $(Get-StateShort $t.StateDesc))`r`n$stmt"
            $rows.Add((New-ResultRow -Status $script:StatusDiffers @base -Note 'GRANT/DENY replace each other at the same scope; statement below sets the reference state.' -Script $sqlText))
            continue
        }

        if ($r -and -not $t) {
            if ($null -eq $on) {
                $rows.Add((New-ResultRow -Status $script:StatusMissing @base -Note "Securable class $($p.ClassDesc) is not scripted by this tool - grant manually.")); continue
            }
            $stmt = Get-PermStatement -StateDesc $r.StateDesc -Permission $p.Permission -OnClause $on -Grantee $TargetGrantee
            $ex = Test-SecurableExists -Perm $p -Inventory $TargetInventory -Scope $Scope -Where $TargetWhere
            if (-not $GranteeAvailable) {
                $sqlText = "-- [$($script:StatusBlocked)] $label`r`n-- $GranteeBlockedReason`r`n" + (ConvertTo-CommentedSql $stmt)
                $rows.Add((New-ResultRow -Status $script:StatusBlocked @base -Note $GranteeBlockedReason -Script $sqlText -Commented $true)); continue
            }
            if (-not $ex.Exists) {
                $sqlText = "-- [$($script:StatusBlocked)] $label`r`n-- $($ex.Note)`r`n" + (ConvertTo-CommentedSql $stmt)
                $rows.Add((New-ResultRow -Status $script:StatusBlocked @base -Note $ex.Note -Script $sqlText -Commented $true)); continue
            }
            if ($Scope -eq 'Database' -and $p.Class -eq 1) { $stmt = Add-ObjectGuard -Perm $p -Statement $stmt -Database $Database }
            $hdr = "-- [$($script:StatusMissing)] $label ($(Get-StateShort $r.StateDesc))"
            if ($ex.Note) { $hdr += "`r`n-- NOTE: $($ex.Note)" }
            $rows.Add((New-ResultRow -Status $script:StatusMissing @base -Note $ex.Note -Script "$hdr`r`n$stmt"))
            continue
        }

        # extra in target
        $sqlText = ''
        if ($IncludeRevokes -and $null -ne $on) {
            $stmt = Get-RevokeStatement -StateDesc $t.StateDesc -Permission $p.Permission -OnClause $on -Grantee $TargetGrantee
            $sqlText = "-- [$($script:StatusExtra)] $label ($(Get-StateShort $t.StateDesc)) - not in reference. Uncomment to remove:`r`n" + (ConvertTo-CommentedSql $stmt)
        }
        $base.Phase = 90; $rows.Add((New-ResultRow -Status $script:StatusExtra @base -Note 'Present on target only. REVOKE is generated commented out.' -Script $sqlText -Commented $true))
    }
    return ,$rows
}

function New-CreateLoginScript {
    param($RefLogin, [string]$TargetLoginName, [hashtable]$TargetInventory, [bool]$UseHash)
    $res = @{ Script = ''; NeedsEdit = $false; Blocked = $false; Note = '' }
    $n = Get-QuotedName $TargetLoginName
    $defDb = $RefLogin.DefaultDatabase
    $dbNote = ''
    if ($defDb -and $TargetInventory -and $TargetInventory.Count -gt 0 -and -not $TargetInventory.ContainsKey(("DATABASE|$defDb").ToLowerInvariant())) {
        $dbNote = "Reference default database [$defDb] does not exist on target - using [master]."
        $defDb = 'master'
    }
    if (-not $defDb) { $defDb = 'master' }
    $opts = "DEFAULT_DATABASE = $(Get-QuotedName $defDb)"
    if ($RefLogin.DefaultLanguage) { $opts += ", DEFAULT_LANGUAGE = $(Get-QuotedName $RefLogin.DefaultLanguage)" }

    switch ($RefLogin.Type) {
        { $_ -in 'U','G' } {
            $s = "CREATE LOGIN $n FROM WINDOWS WITH $opts;"
            if ($TargetLoginName -notmatch '\\') { $res.Note = 'Windows login name has no DOMAIN\ prefix - check the name.' }
            $res.Script = $s
        }
        'S' {
            $pol = if ($null -ne $RefLogin.PolicyChecked) { if ($RefLogin.PolicyChecked) { 'ON' } else { 'OFF' } } else { 'ON' }
            $exp = if ($null -ne $RefLogin.ExpirationChecked) { if ($RefLogin.ExpirationChecked) { 'ON' } else { 'OFF' } } else { 'OFF' }
            if ($UseHash -and $RefLogin.PasswordHash) {
                $res.Script = "CREATE LOGIN $n WITH PASSWORD = $($RefLogin.PasswordHash) HASHED, SID = $($RefLogin.SidHex), $opts, CHECK_POLICY = $pol, CHECK_EXPIRATION = $exp;"
                $res.Note = 'Uses the reference password hash and SID (same password as reference).'
            } else {
                $res.Script = "CREATE LOGIN $n WITH PASSWORD = N'<<SET_PASSWORD_HERE>>', $opts, CHECK_POLICY = $pol, CHECK_EXPIRATION = $exp;`r`n" +
                              "-- Optional: add  SID = $($RefLogin.SidHex)  to keep the same SID as the reference."
                $res.NeedsEdit = $true
                $res.Note = 'Password placeholder must be replaced (script is EDIT-LOCKED until then).'
            }
        }
        default {
            $res.Blocked = $true
            $res.Note = "Login type $($RefLogin.TypeDesc) (certificate/asymmetric key/external) is not scripted - create it manually."
            $res.Script = "-- CREATE LOGIN $n ... ($($RefLogin.TypeDesc)) - create manually."
        }
    }
    if ($RefLogin.IsDisabled) { $res.Script += "`r`nALTER LOGIN $n DISABLE;  -- disabled on reference" }
    if ($dbNote) { $res.Note = (($res.Note, $dbNote) | Where-Object { $_ }) -join ' ' }
    return $res
}

function Compare-ServerLevel {
    param([Parameter(Mandatory)]$RefSnap, [Parameter(Mandatory)]$TgtSnap, [Parameter(Mandatory)][hashtable]$Opt)
    $rows = New-Object System.Collections.Generic.List[object]
    $state = @{ TargetLoginAvailable = $false; TargetLoginCreated = $false; NeedsEditLock = $false }
    $rl = $RefSnap.Login; $tl = $TgtSnap.Login
    $tName = $Opt.TargetLogin
    $nT = Get-QuotedName $tName

    if (-not $rl -and -not $tl) {
        $rows.Add((New-ResultRow -Status $script:StatusInfo -Scope 'Server' -Category 'Login' -Securable $Opt.RefLogin -Reference '-' -Target '-' -Note "Login not found on either server (reference '$($Opt.RefLogin)', target '$tName'). Database users are still compared by name." -Phase 1))
        return @{ Rows = $rows; State = $state }
    }
    if ($rl -and -not $tl) {
        $c = New-CreateLoginScript -RefLogin $rl -TargetLoginName $tName -TargetInventory $TgtSnap.Inventory -UseHash $Opt.IncludeHash
        if ($c.Blocked) {
            $rows.Add((New-ResultRow -Status $script:StatusBlocked -Scope 'Server' -Category 'Login' -SecurableType $rl.TypeDesc -Securable $tName -Reference 'Exists' -Target 'MISSING' -Note $c.Note -Phase 1 -Script ("-- [$($script:StatusBlocked)] Login $tName`r`n" + $c.Script) -Commented $true))
        } else {
            $rows.Add((New-ResultRow -Status $script:StatusMissing -Scope 'Server' -Category 'Login' -SecurableType $rl.TypeDesc -Securable $tName -Reference 'Exists' -Target 'MISSING' -Note $c.Note -Phase 1 -Script ("-- [$($script:StatusMissing)] Login $tName does not exist on target`r`n" + $c.Script)))
            $state.TargetLoginAvailable = $true
            $state.TargetLoginCreated = $true
            $state.NeedsEditLock = $c.NeedsEdit
        }
    }
    elseif (-not $rl -and $tl) {
        $rows.Add((New-ResultRow -Status $script:StatusExtra -Scope 'Server' -Category 'Login' -SecurableType $tl.TypeDesc -Securable $tName -Reference 'MISSING' -Target 'Exists' -Note 'Login exists on target only. Nothing scripted (no DROP is ever generated).' -Phase 1))
        $state.TargetLoginAvailable = $true
    }
    else {
        $state.TargetLoginAvailable = $true
        $rows.Add((New-ResultRow -Status $script:StatusMatch -Scope 'Server' -Category 'Login' -SecurableType $rl.TypeDesc -Securable $tName -Reference 'Exists' -Target 'Exists' -Phase 1))
        if ($rl.Type -ne $tl.Type) {
            $rows.Add((New-ResultRow -Status $script:StatusDiffers -Scope 'Server' -Category 'Login' -Securable $tName -Permission 'Login type' -Reference $rl.TypeDesc -Target $tl.TypeDesc -Note 'Login type differs - cannot be changed in place; review manually.' -Phase 1))
        }
        if ($rl.IsDisabled -ne $tl.IsDisabled) {
            if ($rl.IsDisabled) {
                $s = "-- [$($script:StatusDiffers)] Login $tName is DISABLED on reference but ENABLED on target. Uncomment to disable:`r`n-- ALTER LOGIN $nT DISABLE;"
                $rows.Add((New-ResultRow -Status $script:StatusDiffers -Scope 'Server' -Category 'Login' -Securable $tName -Permission 'Enabled' -Reference 'Disabled' -Target 'Enabled' -Note 'Disable is generated commented out.' -Phase 2 -Script $s -Commented $true))
            } else {
                $s = "-- [$($script:StatusDiffers)] Login $tName is enabled on reference but DISABLED on target`r`nALTER LOGIN $nT ENABLE;"
                $rows.Add((New-ResultRow -Status $script:StatusDiffers -Scope 'Server' -Category 'Login' -Securable $tName -Permission 'Enabled' -Reference 'Enabled' -Target 'Disabled' -Phase 2 -Script $s))
            }
        }
        if ($rl.DefaultDatabase -ine $tl.DefaultDatabase) {
            $exists = $TgtSnap.Inventory.ContainsKey(("DATABASE|$($rl.DefaultDatabase)").ToLowerInvariant())
            if ($exists) {
                $s = "-- [$($script:StatusDiffers)] Default database for $tName`r`nALTER LOGIN $nT WITH DEFAULT_DATABASE = $(Get-QuotedName $rl.DefaultDatabase);"
                $rows.Add((New-ResultRow -Status $script:StatusDiffers -Scope 'Server' -Category 'Login' -Securable $tName -Permission 'Default database' -Reference $rl.DefaultDatabase -Target $tl.DefaultDatabase -Phase 2 -Script $s))
            } else {
                $n = "Reference default database [$($rl.DefaultDatabase)] DOES NOT EXIST on target server."
                $rows.Add((New-ResultRow -Status $script:StatusBlocked -Scope 'Server' -Category 'Login' -Securable $tName -Permission 'Default database' -Reference $rl.DefaultDatabase -Target $tl.DefaultDatabase -Note $n -Phase 2 -Script "-- [$($script:StatusBlocked)] $n`r`n-- ALTER LOGIN $nT WITH DEFAULT_DATABASE = $(Get-QuotedName $rl.DefaultDatabase);" -Commented $true))
            }
        }
        if ($rl.Type -eq 'S' -and $tl.Type -eq 'S') {
            foreach ($pair in @(@('CHECK_POLICY', 'PolicyChecked'), @('CHECK_EXPIRATION', 'ExpirationChecked'))) {
                $rv = $rl.($pair[1]); $tv = $tl.($pair[1])
                if ($null -ne $rv -and $null -ne $tv -and [bool]$rv -ne [bool]$tv) {
                    $val = if ([bool]$rv) { 'ON' } else { 'OFF' }
                    $s = "-- [$($script:StatusDiffers)] $($pair[0]) for $tName`r`nALTER LOGIN $nT WITH $($pair[0]) = $val;"
                    $rows.Add((New-ResultRow -Status $script:StatusDiffers -Scope 'Server' -Category 'Login' -Securable $tName -Permission $pair[0] -Reference ([string][bool]$rv) -Target ([string][bool]$tv) -Phase 2 -Script $s))
                }
            }
        }
        if ($rl.SidHex -ne $tl.SidHex) {
            $rows.Add((New-ResultRow -Status $script:StatusInfo -Scope 'Server' -Category 'Login' -Securable $tName -Permission 'SID' -Reference $rl.SidHex -Target $tl.SidHex -Note 'SIDs differ (normal for SQL logins created separately). Matters only when restoring databases between servers.' -Phase 2))
        }
    }

    # server role membership
    $refRoles = @{}; foreach ($r in @($RefSnap.ServerRoles)) { if ($r) { $refRoles[$r.Name.ToLowerInvariant()] = $r } }
    $tgtRoles = @{}; foreach ($r in @($TgtSnap.ServerRoles)) { if ($r) { $tgtRoles[$r.Name.ToLowerInvariant()] = $r } }
    foreach ($k in (@($refRoles.Keys) + @($tgtRoles.Keys) | Sort-Object -Unique)) {
        $r = $refRoles[$k]; $t = $tgtRoles[$k]; $name = if ($r) { $r.Name } else { $t.Name }
        $base = @{ Scope = 'Server'; Grantee = $tName; Category = 'Server role'; SecurableType = 'SERVER_ROLE'; Securable = $name; Permission = 'MEMBER'; Phase = 3 }
        if ($r -and $t) { $rows.Add((New-ResultRow -Status $script:StatusMatch @base -Reference 'Member' -Target 'Member')); continue }
        if ($r) {
            $stmt = "ALTER SERVER ROLE $(Get-QuotedName $name) ADD MEMBER $nT;"
            $roleExists = $TgtSnap.Inventory.ContainsKey(("SERVER_PRINCIPAL|$name").ToLowerInvariant())
            if (-not $state.TargetLoginAvailable) {
                $n = "Login $tName missing on target and could not be scripted."
                $rows.Add((New-ResultRow -Status $script:StatusBlocked @base -Reference 'Member' -Target '-' -Note $n -Script ("-- [$($script:StatusBlocked)] $n`r`n" + (ConvertTo-CommentedSql $stmt)) -Commented $true))
            } elseif (-not $roleExists) {
                $n = "Server role [$name] DOES NOT EXIST on target server. Create it first."
                $rows.Add((New-ResultRow -Status $script:StatusBlocked @base -Reference 'Member' -Target '-' -Note $n -Script ("-- [$($script:StatusBlocked)] $n`r`n-- CREATE SERVER ROLE $(Get-QuotedName $name);`r`n" + (ConvertTo-CommentedSql $stmt)) -Commented $true))
            } else {
                $note = if ($name -ieq 'sysadmin') { 'WARNING: sysadmin membership - confirm this is really wanted on the target.' } else { '' }
                $rows.Add((New-ResultRow -Status $script:StatusMissing @base -Reference 'Member' -Target '-' -Note $note -Script "-- [$($script:StatusMissing)] Server role $name membership`r`n$stmt"))
            }
        } else {
            $s = ''
            if ($Opt.IncludeRevokes) { $s = "-- [$($script:StatusExtra)] Server role $name membership exists on target only. Uncomment to remove:`r`n-- ALTER SERVER ROLE $(Get-QuotedName $name) DROP MEMBER $nT;" }
            $base.Phase = 90; $rows.Add((New-ResultRow -Status $script:StatusExtra @base -Reference '-' -Target 'Member' -Note 'Target only.' -Script $s -Commented $true))
        }
    }

    # server permissions
    $permRows = Compare-PermissionSet -RefPerms $RefSnap.ServerPerms -TgtPerms $TgtSnap.ServerPerms -Scope 'Server' `
        -TargetGrantee $tName -GranteeLabel $tName -TargetInventory $TgtSnap.Inventory -TargetWhere "server [$($TgtSnap.ServerName)]" `
        -GranteeAvailable $state.TargetLoginAvailable -GranteeBlockedReason "Login $tName missing on target and could not be scripted." `
        -IncludeRevokes $Opt.IncludeRevokes -Phase 4
    foreach ($x in $permRows) { $rows.Add($x) }

    return @{ Rows = $rows; State = $state }
}

function Get-SsisObjectLabel {
    param($P)
    switch ($P.ObjectType) {
        1 { "Folder [$($P.Folder)]" }
        2 { "Project [$($P.Folder)]\[$($P.ObjectName)]" }
        4 { "Environment [$($P.Folder)]\[$($P.ObjectName)]" }
    }
}

$script:SsisPermNames = @{ 1 = 'READ'; 2 = 'MODIFY'; 3 = 'EXECUTE'; 4 = 'MANAGE_PERMISSIONS'; 100 = 'CREATE_OBJECTS'; 101 = 'READ_OBJECTS'; 102 = 'MODIFY_OBJECTS'; 103 = 'EXECUTE_OBJECTS'; 104 = 'MANAGE_OBJECT_PERMISSIONS' }

function Get-SsisGrantScript {
    param($P, [string]$UserName, [string]$Proc = 'grant_permission')
    $f = Get-SqlLiteral $P.Folder; $o = Get-SqlLiteral $P.ObjectName
    switch ($P.ObjectType) {
        1 { $lookup = "SELECT @oid = f.folder_id FROM catalog.folders AS f WHERE f.name = $f;" }
        2 { $lookup = "SELECT @oid = p.project_id FROM catalog.projects AS p JOIN catalog.folders AS f ON f.folder_id = p.folder_id WHERE f.name = $f AND p.name = $o;" }
        4 { $lookup = "SELECT @oid = e.environment_id FROM catalog.environments AS e JOIN catalog.folders AS f ON f.folder_id = e.folder_id WHERE f.name = $f AND e.name = $o;" }
    }
    $label = (Get-SsisObjectLabel $P).Replace("'", "''")
@"
DECLARE @pid int = DATABASE_PRINCIPAL_ID($(Get-SqlLiteral $UserName)), @oid bigint;
$lookup
IF @pid IS NULL OR @oid IS NULL
    PRINT N'SKIPPED: user or SSIS object $label not found in SSISDB.';
ELSE
    EXEC catalog.$Proc @object_type = $($P.ObjectType), @object_id = @oid, @principal_id = @pid, @permission_type = $($P.PermissionType);
GO
"@
}

function Compare-Database {
    param(
        [Parameter(Mandatory)][string]$Database,
        [Parameter(Mandatory)]$RefDb, [Parameter(Mandatory)]$TgtDb,
        [Parameter(Mandatory)][hashtable]$Opt, [Parameter(Mandatory)][hashtable]$ServerState,
        [string]$TargetServerName
    )
    $rows = New-Object System.Collections.Generic.List[object]
    $where = "database [$Database] on [$TargetServerName]"
    $dbState = @{ TargetMissing = $false }

    if (-not $RefDb.Exists -and -not $TgtDb.Exists) {
        $rows.Add((New-ResultRow -Status $script:StatusInfo -Scope 'Database' -Database $Database -Category 'Database' -Securable $Database -Note "Not accessible on either server. Ref: $($RefDb.Error) Target: $($TgtDb.Error)" -Phase 0))
        return @{ Rows = $rows; State = $dbState }
    }
    if ($RefDb.Exists -and -not $TgtDb.Exists) {
        $dbState.TargetMissing = $true
        $n = "Database [$Database] DOES NOT EXIST (or is not accessible) on target [$TargetServerName]. $($TgtDb.Error)"
        $rows.Add((New-ResultRow -Status $script:StatusBlocked -Scope 'Database' -Database $Database -Category 'Database' -Securable $Database -Reference 'Exists' -Target 'MISSING' -Note $n -Phase 0 -Script "-- [$($script:StatusBlocked)] $n" -Commented $true))
        if ($RefDb.User) {
            foreach ($rr in @($RefDb.Roles)) {
                $rows.Add((New-ResultRow -Status $script:StatusBlocked -Scope 'Database' -Database $Database -Grantee $RefDb.User.Name -Category 'Database role' -SecurableType 'DATABASE_ROLE' -Securable $rr.Name -Permission 'MEMBER' -Reference 'Member' -Target '-' -Note 'Database missing on target.' -Phase 20))
            }
            foreach ($p in @($RefDb.Perms)) {
                $rows.Add((New-ResultRow -Status $script:StatusBlocked -Scope 'Database' -Database $Database -Grantee $RefDb.User.Name -Category (Get-ObjectCategory $p.SecType) -SecurableType $p.SecType -Securable $p.Display -Permission $p.Permission -Reference (Get-StateShort $p.StateDesc) -Target '-' -Note 'Database missing on target.' -Phase 30))
            }
        }
        return @{ Rows = $rows; State = $dbState }
    }
    if (-not $RefDb.Exists -and $TgtDb.Exists) {
        $rows.Add((New-ResultRow -Status $script:StatusExtra -Scope 'Database' -Database $Database -Category 'Database' -Securable $Database -Reference 'MISSING' -Target 'Exists' -Note "Database exists on target only (or is not accessible on reference). $($RefDb.Error)" -Phase 0))
        return @{ Rows = $rows; State = $dbState }
    }

    $ru = $RefDb.User; $tu = $TgtDb.User
    if (-not $ru -and -not $tu) {
        $rows.Add((New-ResultRow -Status $script:StatusInfo -Scope 'Database' -Database $Database -Category 'User' -Securable $Opt.RefLogin -Reference '-' -Target '-' -Note 'No user for this login in either database.' -Phase 10))
        return @{ Rows = $rows; State = $dbState }
    }

    # decide target user name
    if ($tu) { $tUser = $tu.Name }
    elseif ($ru.Name -ieq $Opt.RefLogin) { $tUser = $Opt.TargetLogin }
    else { $tUser = $ru.Name }
    $qU = Get-QuotedName $tUser
    $granteeAvailable = $true
    $blockedReason = ''

    if ($ru -and -not $tu) {
        $needsLogin = ($ru.AuthType -eq 'INSTANCE') -or ($ru.Type -in 'U','G' -and $ru.AuthType -ne 'DATABASE')
        $schemaClause = ''
        $schemaNote = ''
        if ($ru.DefaultSchema -and $ru.Type -in 'S','U','G') {
            if ($TgtDb.Inventory.ContainsKey(("SCHEMA||$($ru.DefaultSchema)").ToLowerInvariant())) {
                $schemaClause = " WITH DEFAULT_SCHEMA = $(Get-QuotedName $ru.DefaultSchema)"
            } else {
                $schemaNote = " Default schema [$($ru.DefaultSchema)] DOES NOT EXIST in target - created without it."
            }
        }
        if ($ru.AuthType -eq 'NONE') {
            $stmt = "CREATE USER $qU WITHOUT LOGIN$schemaClause;"
            $rows.Add((New-ResultRow -Status $script:StatusMissing -Scope 'Database' -Database $Database -Grantee $tUser -Category 'User' -SecurableType $ru.TypeDesc -Securable $tUser -Reference 'Exists' -Target 'MISSING' -Note ("User without login.$schemaNote").Trim() -Phase 10 -Script "-- [$($script:StatusMissing)] User $tUser`r`n$stmt"))
        }
        elseif ($ru.AuthType -eq 'DATABASE') {
            $granteeAvailable = $false
            $blockedReason = "Contained database user $tUser must be created manually (needs a password)."
            $rows.Add((New-ResultRow -Status $script:StatusBlocked -Scope 'Database' -Database $Database -Grantee $tUser -Category 'User' -SecurableType $ru.TypeDesc -Securable $tUser -Reference 'Exists' -Target 'MISSING' -Note $blockedReason -Phase 10 -Script "-- [$($script:StatusBlocked)] $blockedReason`r`n-- CREATE USER $qU WITH PASSWORD = N'<<SET_PASSWORD_HERE>>';" -Commented $true))
        }
        elseif ($needsLogin -and -not $ServerState.TargetLoginAvailable) {
            $granteeAvailable = $false
            $blockedReason = "Login $($Opt.TargetLogin) is missing on target and could not be scripted - user $tUser cannot be created."
            $rows.Add((New-ResultRow -Status $script:StatusBlocked -Scope 'Database' -Database $Database -Grantee $tUser -Category 'User' -SecurableType $ru.TypeDesc -Securable $tUser -Reference 'Exists' -Target 'MISSING' -Note $blockedReason -Phase 10 -Script "-- [$($script:StatusBlocked)] $blockedReason`r`n-- CREATE USER $qU FOR LOGIN $(Get-QuotedName $Opt.TargetLogin)$schemaClause;" -Commented $true))
        }
        else {
            $stmt = "CREATE USER $qU FOR LOGIN $(Get-QuotedName $Opt.TargetLogin)$schemaClause;"
            $n = "User missing in target database.$schemaNote"
            if ($ServerState.TargetLoginCreated) { $n += ' Login is created in the server section of this script.' }
            $rows.Add((New-ResultRow -Status $script:StatusMissing -Scope 'Database' -Database $Database -Grantee $tUser -Category 'User' -SecurableType $ru.TypeDesc -Securable $tUser -Reference 'Exists' -Target 'MISSING' -Note $n.Trim() -Phase 10 -Script "-- [$($script:StatusMissing)] User $tUser in [$Database]`r`n$stmt"))
        }
    }
    elseif (-not $ru -and $tu) {
        $rows.Add((New-ResultRow -Status $script:StatusExtra -Scope 'Database' -Database $Database -Grantee $tUser -Category 'User' -SecurableType $tu.TypeDesc -Securable $tUser -Reference 'MISSING' -Target 'Exists' -Note 'User exists in target database only. Nothing scripted (no DROP USER is generated).' -Phase 10))
    }
    else {
        $rows.Add((New-ResultRow -Status $script:StatusMatch -Scope 'Database' -Database $Database -Grantee $tUser -Category 'User' -SecurableType $tu.TypeDesc -Securable $tUser -Reference 'Exists' -Target 'Exists' -Phase 10))
        if (($ru.DefaultSchema + '') -ine ($tu.DefaultSchema + '') -and $ru.DefaultSchema) {
            if ($TgtDb.Inventory.ContainsKey(("SCHEMA||$($ru.DefaultSchema)").ToLowerInvariant())) {
                $rows.Add((New-ResultRow -Status $script:StatusDiffers -Scope 'Database' -Database $Database -Grantee $tUser -Category 'User' -Securable $tUser -Permission 'Default schema' -Reference $ru.DefaultSchema -Target $tu.DefaultSchema -Phase 11 -Script "-- [$($script:StatusDiffers)] Default schema of $tUser`r`nALTER USER $qU WITH DEFAULT_SCHEMA = $(Get-QuotedName $ru.DefaultSchema);"))
            } else {
                $n = "Schema [$($ru.DefaultSchema)] DOES NOT EXIST in $where."
                $rows.Add((New-ResultRow -Status $script:StatusBlocked -Scope 'Database' -Database $Database -Grantee $tUser -Category 'User' -Securable $tUser -Permission 'Default schema' -Reference $ru.DefaultSchema -Target $tu.DefaultSchema -Note $n -Phase 11 -Script "-- [$($script:StatusBlocked)] $n`r`n-- ALTER USER $qU WITH DEFAULT_SCHEMA = $(Get-QuotedName $ru.DefaultSchema);" -Commented $true))
            }
        }
        # orphan / wrong mapping on target
        if ($ServerState.TargetLoginAvailable -and $tu.AuthType -in @('INSTANCE','WINDOWS') -and $tu.Type -ne 'G' -and $tu.MappedLogin -ine $Opt.TargetLogin) {
            $cur = if ($tu.MappedLogin) { "mapped to login [$($tu.MappedLogin)]" } else { 'ORPHANED (no matching login SID)' }
            $n = "Target user $tUser is $cur; expected login [$($Opt.TargetLogin)]."
            $rows.Add((New-ResultRow -Status $script:StatusDiffers -Scope 'Database' -Database $Database -Grantee $tUser -Category 'User' -Securable $tUser -Permission 'Login mapping' -Reference ($ru.MappedLogin + '') -Target ($tu.MappedLogin + '') -Note $n -Phase 11 -Script "-- [$($script:StatusDiffers)] $n`r`nALTER USER $qU WITH LOGIN = $(Get-QuotedName $Opt.TargetLogin);"))
        }
    }

    # database role membership
    $refRoles = @{}; foreach ($r in @($RefDb.Roles)) { if ($r) { $refRoles[$r.Name.ToLowerInvariant()] = $r } }
    $tgtRoles = @{}; foreach ($r in @($TgtDb.Roles)) { if ($r) { $tgtRoles[$r.Name.ToLowerInvariant()] = $r } }
    $rolesToCreate = New-Object System.Collections.Generic.List[string]
    foreach ($k in (@($refRoles.Keys) + @($tgtRoles.Keys) | Sort-Object -Unique)) {
        $r = $refRoles[$k]; $t = $tgtRoles[$k]; $name = if ($r) { $r.Name } else { $t.Name }
        $isFixed = if ($r) { $r.IsFixed } else { $t.IsFixed }
        $base = @{ Scope = 'Database'; Database = $Database; Grantee = $tUser; Category = 'Database role'; SecurableType = $(if ($isFixed) { 'FIXED_DATABASE_ROLE' } else { 'DATABASE_ROLE' }); Securable = $name; Permission = 'MEMBER'; Phase = 20 }
        if ($r -and $t) { $rows.Add((New-ResultRow -Status $script:StatusMatch @base -Reference 'Member' -Target 'Member')); continue }
        if ($r) {
            $stmt = "ALTER ROLE $(Get-QuotedName $name) ADD MEMBER $qU;"
            if (-not $granteeAvailable) {
                $rows.Add((New-ResultRow -Status $script:StatusBlocked @base -Reference 'Member' -Target '-' -Note $blockedReason -Script ("-- [$($script:StatusBlocked)] $blockedReason`r`n" + (ConvertTo-CommentedSql $stmt)) -Commented $true))
                continue
            }
            $roleExists = $TgtDb.Inventory.ContainsKey(("DATABASE_PRINCIPAL||$name").ToLowerInvariant())
            $prefix = ''
            $note = ''
            if (-not $roleExists) {
                $prefix = "CREATE ROLE $(Get-QuotedName $name) AUTHORIZATION [dbo];`r`n"
                $note = "Role [$name] DOES NOT EXIST in $where - script creates it."
                if ($Opt.IncludeRolePerms) { $note += ' Its permissions are scripted in the role section.' } else { $note += ' Enable role-permission compare to also script its permissions.' }
                $rolesToCreate.Add($name)
            }
            if ($name -ieq 'db_owner') { $note = (($note, 'WARNING: db_owner membership - confirm this is really wanted.') | Where-Object { $_ }) -join ' ' }
            $hdr = "-- [$($script:StatusMissing)] Role $name membership"
            if ($note) { $hdr += "`r`n-- NOTE: $note" }
            $rows.Add((New-ResultRow -Status $script:StatusMissing @base -Reference 'Member' -Target '-' -Note $note -Script "$hdr`r`n$prefix$stmt"))
        } else {
            $s = ''
            if ($Opt.IncludeRevokes) { $s = "-- [$($script:StatusExtra)] Role $name membership exists on target only. Uncomment to remove:`r`n-- ALTER ROLE $(Get-QuotedName $name) DROP MEMBER $qU;" }
            $base.Phase = 90; $rows.Add((New-ResultRow -Status $script:StatusExtra @base -Reference '-' -Target 'Member' -Note 'Target only.' -Script $s -Commented $true))
        }
    }

    # direct permissions
    $permRows = Compare-PermissionSet -RefPerms $RefDb.Perms -TgtPerms $TgtDb.Perms -Scope 'Database' -Database $Database `
        -TargetGrantee $tUser -GranteeLabel $tUser -TargetInventory $TgtDb.Inventory -TargetWhere $where `
        -GranteeAvailable $granteeAvailable -GranteeBlockedReason $blockedReason -IncludeRevokes $Opt.IncludeRevokes -Phase 30
    foreach ($x in $permRows) { $rows.Add($x) }

    # permissions of user-defined roles the user is a member of (on reference)
    if ($Opt.IncludeRolePerms -and $ru) {
        foreach ($role in @($RefDb.Roles | Where-Object { -not $_.IsFixed })) {
            $rp = @($RefDb.RolePerms[$role.Name])
            $tp = @($TgtDb.RolePerms[$role.Name])
            $roleAvail = $TgtDb.RolePerms.ContainsKey($role.Name) -or $rolesToCreate.Contains($role.Name)
            $rr = Compare-PermissionSet -RefPerms $rp -TgtPerms $tp -Scope 'Database' -Database $Database `
                -TargetGrantee $role.Name -GranteeLabel "role:$($role.Name)" -TargetInventory $TgtDb.Inventory -TargetWhere $where `
                -GranteeAvailable $roleAvail -GranteeBlockedReason "Role [$($role.Name)] does not exist in $where and is not being created." `
                -IncludeRevokes $Opt.IncludeRevokes -Phase 40
            foreach ($x in $rr) { $x.Scope = 'Database (role)'; $rows.Add($x) }
        }
    }

    # SSISDB catalog permissions
    if ($Opt.IncludeSsis -and $Database -ieq 'SSISDB') {
        $rmap = @{}; foreach ($p in @($RefDb.SsisPerms)) { if ($p) { $rmap[$p.Key] = $p } }
        $tmap = @{}; foreach ($p in @($TgtDb.SsisPerms)) { if ($p) { $tmap[$p.Key] = $p } }
        foreach ($k in (@($rmap.Keys) + @($tmap.Keys) | Sort-Object -Unique)) {
            $r = $rmap[$k]; $t = $tmap[$k]; $p = if ($r) { $r } else { $t }
            $permName = $script:SsisPermNames[[int]$p.PermissionType]
            $label = Get-SsisObjectLabel $p
            $base = @{ Scope = 'SSIS catalog'; Database = $Database; Grantee = $tUser; Category = 'SSIS ' + @{1='folder';2='project';4='environment'}[[int]$p.ObjectType]; SecurableType = 'SSIS_OBJECT'; Securable = $label; Permission = $permName; Phase = 50 }
            $rs = if ($r) { if ($r.IsDeny) { 'DENY' } else { 'GRANT' } } else { '-' }
            $ts = if ($t) { if ($t.IsDeny) { 'DENY' } else { 'GRANT' } } else { '-' }
            if ($r -and $t -and $rs -eq $ts) { $rows.Add((New-ResultRow -Status $script:StatusMatch @base -Reference $rs -Target $ts)); continue }
            if ($r) {
                $proc = if ($r.IsDeny) { 'deny_permission' } else { 'grant_permission' }
                $exists = $TgtDb.SsisInventory.ContainsKey(("{0}|{1}|{2}" -f $p.ObjectType, $p.Folder, $(if ($p.ObjectType -eq 1) { '' } else { $p.ObjectName })).ToLowerInvariant())
                $sc = Get-SsisGrantScript -P $r -UserName $tUser -Proc $proc
                $status = if ($t) { $script:StatusDiffers } else { $script:StatusMissing }
                if (-not $granteeAvailable) {
                    $rows.Add((New-ResultRow -Status $script:StatusBlocked @base -Reference $rs -Target $ts -Note $blockedReason -Script ("-- [$($script:StatusBlocked)] $label $permName`r`n" + (ConvertTo-CommentedSql $sc)) -Commented $true))
                } elseif (-not $exists) {
                    $n = "$label DOES NOT EXIST in SSISDB on target - deploy it first."
                    $rows.Add((New-ResultRow -Status $script:StatusBlocked @base -Reference $rs -Target $ts -Note $n -Script ("-- [$($script:StatusBlocked)] $n`r`n" + (ConvertTo-CommentedSql $sc)) -Commented $true))
                } else {
                    $rows.Add((New-ResultRow -Status $status @base -Reference $rs -Target $ts -Script "-- [$status] $label : $permName ($rs)`r`n$sc"))
                }
            } else {
                $s = ''
                if ($Opt.IncludeRevokes) { $s = "-- [$($script:StatusExtra)] $label $permName exists on target only. Uncomment to remove:`r`n" + (ConvertTo-CommentedSql (Get-SsisGrantScript -P $t -UserName $tUser -Proc 'revoke_permission')) }
                $base.Phase = 90; $rows.Add((New-ResultRow -Status $script:StatusExtra @base -Reference $rs -Target $ts -Note 'Target only.' -Script $s -Commented $true))
            }
        }
    }
    return @{ Rows = $rows; State = $dbState }
}

#endregion

#region ---------------------------------------------------------------- Sync script builder

function Get-StopBlock {
    param([string]$Tag, [string]$Message, [string[]]$Explain)
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("/* ==================== $Tag ====================")
    foreach ($e in $Explain) { $lines.Add("   $e") }
    $lines.Add("   ==================================================== */")
    $lines.Add("-- >>> $Tag START (delete from here ...)")
    $lines.Add("RAISERROR($(Get-SqlLiteral $Message), 16, 1) WITH NOWAIT;")
    $lines.Add("SET NOEXEC ON;")
    $lines.Add("-- <<< $Tag END (... to here)")
    $lines.Add("GO")
    return ($lines -join "`r`n")
}

function Build-SyncScript {
    param([Parameter(Mandatory)]$Result)
    $o = $Result.Options
    $tgt = $Result.TargetServerName
    $ref = $Result.ReferenceServerName
    $rows = @(foreach ($r in $Result.Rows) { $r })
    $sb = New-Object System.Text.StringBuilder
    $nl = "`r`n"
    $cnt = @{}
    foreach ($s in @($script:StatusMissing, $script:StatusExtra, $script:StatusDiffers, $script:StatusBlocked, $script:StatusMatch)) {
        $cnt[$s] = @($rows | Where-Object { $_.Status -eq $s }).Count
    }

    [void]$sb.Append(@"
/*==========================================================================================
  LOGIN / USER PERMISSION SYNC SCRIPT  -  GENERATED, REVIEW BEFORE RUNNING
------------------------------------------------------------------------------------------
  Generated   : $($Result.Generated.ToString('yyyy-MM-dd HH:mm:ss')) by $($Result.GeneratedBy) on $($Result.GeneratedOn)
  Tool        : $($script:AppName) v$($script:AppVersion)  (read-only; the tool never runs this script)
  Reference   : $ref $(if ($o.RefIsProd) { '[PROD]' } else { '' })  (source of truth - NOT changed)
  Target      : $tgt $(if ($o.TargetIsProd) { '[PROD]' } else { '' })  (this script changes ONLY the target)
  Login       : $($o.RefLogin) (reference)  ->  $($o.TargetLogin) (target)
  Databases   : $((@($Result.Databases) -join ', '))

  >>> RUN ONLY ON SERVER: $tgt <<<
  A guard below stops the whole script (SET NOEXEC ON) on any other server.

  Summary     : Missing in target = $($cnt[$script:StatusMissing]), State differs = $($cnt[$script:StatusDiffers]),
                BLOCKED (securable missing on target) = $($cnt[$script:StatusBlocked]) (commented out),
                Extra on target = $($cnt[$script:StatusExtra]) (REVOKE commented out), Matching = $($cnt[$script:StatusMatch])

  Legend      : Lines starting with -- are NOT executed. BLOCKED items list what is missing on the
                target (table, procedure, schema, role, database ...). Deploy those first, then
                uncomment the matching statements.
==========================================================================================*/
SET NOEXEC OFF;
SET NOCOUNT ON;
GO

/* ---------- WRONG-SERVER GUARD (do not remove) ---------- */
DECLARE @this_server nvarchar(256) = CONVERT(nvarchar(256), SERVERPROPERTY('ServerName'));
IF UPPER(@this_server) <> UPPER($(Get-SqlLiteral $tgt))
BEGIN
    RAISERROR(N'*** WRONG SERVER *** This script is only for [%s] but you are connected to [%s]. NOTHING will be executed.', 16, 1, $(Get-SqlLiteral $tgt), @this_server) WITH NOWAIT;
    SET NOEXEC ON;
END
ELSE
    PRINT N'Server check passed: ' + @this_server;
GO

"@)

    if ($o.TargetIsProd) {
        [void]$sb.Append((Get-StopBlock -Tag 'PROD LOCK' -Message "PROD LOCK: target [$tgt] is flagged as PRODUCTION. Nothing was executed. Remove the PROD LOCK block only after review/change approval." -Explain @(
            "The target [$tgt] was ticked as PRODUCTION when this script was generated.",
            'This block stops execution of the WHOLE script on purpose.',
            'To run it: get the change approved, then DELETE everything between the',
            'PROD LOCK START and PROD LOCK END markers below and run again.'
        )) + $nl + $nl)
    }
    if ($Result.NeedsEditLock) {
        [void]$sb.Append((Get-StopBlock -Tag 'EDIT LOCK' -Message "EDIT LOCK: a password placeholder (<<SET_PASSWORD_HERE>>) must be replaced first. Nothing was executed." -Explain @(
            'A login must be created and no password hash was available.',
            'Replace <<SET_PASSWORD_HERE>> with the real password, then DELETE this block.'
        )) + $nl + $nl)
    }

    # server section
    $srvRows = @($rows | Where-Object { $_.Database -eq '' -and $_.Script } | Sort-Object Phase)
    [void]$sb.Append("/*==================== SERVER LEVEL on [$tgt] ====================*/$nl")
    if ($srvRows.Count -eq 0) {
        [void]$sb.Append("-- No server-level changes needed.$nl$nl")
    } else {
        [void]$sb.Append("USE [master];${nl}GO$nl")
        foreach ($r in $srvRows) { [void]$sb.Append($r.Script + $nl + $nl) }
        [void]$sb.Append("GO$nl$nl")
    }

    foreach ($db in @($Result.Databases)) {
        $dbRows = @($rows | Where-Object { $_.Database -eq $db -and $_.Script } | Sort-Object Phase)
        [void]$sb.Append("/*==================== DATABASE [$db] on [$tgt] ====================*/$nl")
        if ($dbRows.Count -eq 0) { [void]$sb.Append("-- No changes needed in [$db].$nl$nl"); continue }
        $missingDb = $Result.MissingTargetDbs -contains $db
        $activeRows = @($dbRows | Where-Object { -not $_.Commented })
        if ($missingDb -or $activeRows.Count -eq 0) {
            foreach ($r in $dbRows) { [void]$sb.Append($r.Script + $nl + $nl) }
            continue
        }
        [void]$sb.Append(@"
USE $(Get-QuotedName $db);
GO
IF DB_NAME() <> $(Get-SqlLiteral $db)
BEGIN
    RAISERROR(N'*** WRONG DATABASE *** expected [%s]. Execution stopped.', 16, 1, $(Get-SqlLiteral $db)) WITH NOWAIT;
    SET NOEXEC ON;
END
GO

"@)
        foreach ($r in $dbRows) {
            [void]$sb.Append($r.Script.TrimEnd() + $nl)
            if ($r.Script.TrimEnd() -notmatch 'GO$') { [void]$sb.Append($nl) }
        }
        [void]$sb.Append("GO$nl$nl")
    }

    [void]$sb.Append(@"
/* End of script. If a WRONG SERVER / WRONG DATABASE / PROD LOCK / EDIT LOCK error appeared above,
   NOTHING after it was executed. The next line restores normal execution for this session. */
SET NOEXEC OFF;
GO
"@)
    return $sb.ToString()
}

#endregion

#region ---------------------------------------------------------------- Orchestration

function Invoke-UserPermissionCompare {
    <#
      Collects both sides and compares. $Log is a scriptblock taking a message.
      Returns a result object with Rows, Script, etc. Never writes to any server.
    #>
    param(
        [Parameter(Mandatory)]$RefConn, [Parameter(Mandatory)]$TgtConn,
        [Parameter(Mandatory)][hashtable]$Opt, [string[]]$Databases = @(),
        [scriptblock]$Log = { param($m) Write-Host $m }
    )
    & $Log "Reading reference server [$($RefConn.Server)] ..."
    $refSnap = Get-ServerSnapshot -ConnInfo $RefConn -LoginName $Opt.RefLogin -IncludeHash $Opt.IncludeHash
    & $Log "  connected as $($refSnap.ConnectedAs); actual name $($refSnap.ServerName); v$($refSnap.Version)"
    & $Log "Reading target server [$($TgtConn.Server)] ..."
    $tgtSnap = Get-ServerSnapshot -ConnInfo $TgtConn -LoginName $Opt.TargetLogin -IncludeHash $false
    & $Log "  connected as $($tgtSnap.ConnectedAs); actual name $($tgtSnap.ServerName); v$($tgtSnap.Version)"

    if ($refSnap.ServerName -ieq $tgtSnap.ServerName) {
        throw "Reference and target resolve to the SAME instance [$($refSnap.ServerName)]. Comparison stopped."
    }
    foreach ($s in @($refSnap, $tgtSnap)) {
        if (-not $s.IsSysAdmin -and -not $s.HasViewAnyDef) {
            & $Log "  WARNING: you lack VIEW ANY DEFINITION on [$($s.ServerName)] - catalog rows may be hidden and show as false differences."
        }
    }

    $rows = New-Object System.Collections.Generic.List[object]
    $srv = Compare-ServerLevel -RefSnap $refSnap -TgtSnap $tgtSnap -Opt $Opt
    foreach ($r in $srv.Rows) { $rows.Add($r) }

    $missingDbs = New-Object System.Collections.Generic.List[string]
    $refSid = if ($refSnap.Login) { $refSnap.Login.SidHex } else { $null }
    $tgtSid = if ($tgtSnap.Login) { $tgtSnap.Login.SidHex } else { $null }
    foreach ($db in $Databases) {
        & $Log "Database [$db] ..."
        $refDb = Get-DbSnapshot -ConnInfo $RefConn -Database $db -LoginSidHex $refSid -UserName $Opt.RefLogin -IncludeRolePerms $Opt.IncludeRolePerms -IncludeSsis $Opt.IncludeSsis
        $extraRoles = @($refDb.Roles | Where-Object { -not $_.IsFixed } | ForEach-Object { $_.Name })
        $tgtDb = Get-DbSnapshot -ConnInfo $TgtConn -Database $db -LoginSidHex $tgtSid -UserName $Opt.TargetLogin -ExtraRoleNames $extraRoles -IncludeRolePerms $Opt.IncludeRolePerms -IncludeSsis $Opt.IncludeSsis
        if ($refDb.Error) { & $Log "  reference: $($refDb.Error)" }
        if ($tgtDb.Error) { & $Log "  target: $($tgtDb.Error)" }
        $c = Compare-Database -Database $db -RefDb $refDb -TgtDb $tgtDb -Opt $Opt -ServerState $srv.State -TargetServerName $tgtSnap.ServerName
        if ($c.State.TargetMissing) { $missingDbs.Add($db) }
        foreach ($r in $c.Rows) { $rows.Add($r) }
        if ('System.Windows.Forms.Application' -as [type]) { [System.Windows.Forms.Application]::DoEvents() }
    }

    $result = [pscustomobject]@{
        Generated           = Get-Date
        GeneratedBy         = [Environment]::UserName
        GeneratedOn         = [Environment]::MachineName
        ReferenceServerName = $refSnap.ServerName
        TargetServerName    = $tgtSnap.ServerName
        ReferenceSnapshot   = $refSnap
        TargetSnapshot      = $tgtSnap
        Options             = $Opt
        Databases           = $Databases
        MissingTargetDbs    = $missingDbs
        NeedsEditLock       = [bool]$srv.State.NeedsEditLock
        Rows                = $rows
        Script              = ''
    }
    $result.Script = Build-SyncScript -Result $result
    & $Log ("Done. {0} rows compared." -f $rows.Count)
    return $result
}

#endregion

#region ---------------------------------------------------------------- Settings cache

function Get-Settings {
    $default = [pscustomobject]@{
        Servers = @(); ServersLoadedAt = $null; ProdFlags = @{}
        Central = [pscustomobject]@{ Server = ''; Database = ''; Table = ''; Column = ''; Query = '' }
        LastRef = ''; LastTgt = ''; RefLogin = 'ssisuser'; TargetLogin = ''
    }
    if (-not (Test-Path $script:CacheFile)) { return $default }
    try {
        $s = Get-Content -Raw -Path $script:CacheFile | ConvertFrom-Json
        foreach ($name in @('Servers','ServersLoadedAt','Central','LastRef','LastTgt','RefLogin','TargetLogin')) {
            $prop = $s.PSObject.Properties[$name]
            if ($prop -and $null -ne $prop.Value) { $default.$name = $prop.Value }
        }
        $default.Servers = @($default.Servers | Where-Object { $_ })
        $flags = @{}
        $pf = $s.PSObject.Properties['ProdFlags']
        if ($pf -and $pf.Value) { foreach ($p in $pf.Value.PSObject.Properties) { $flags[$p.Name] = [bool]$p.Value } }
        $default.ProdFlags = $flags
        return $default
    } catch { return $default }
}

function Save-Settings {
    param($Settings)
    if (-not (Test-Path $script:CacheDir)) { [void](New-Item -ItemType Directory -Path $script:CacheDir -Force) }
    $Settings | ConvertTo-Json -Depth 5 | Set-Content -Path $script:CacheFile -Encoding UTF8
}

function Get-ServersFromCentral {
    param([Parameter(Mandatory)]$ConnInfo, [string]$Database, [string]$Table, [string]$Column, [string]$Query)
    if ([string]::IsNullOrWhiteSpace($Query)) {
        if ([string]::IsNullOrWhiteSpace($Table) -or [string]::IsNullOrWhiteSpace($Column)) { throw 'Give either a query, or a table and a column.' }
        $Query = "SELECT DISTINCT $(Get-QuotedName $Column.Trim([char[]]'[] ')) AS server_name FROM $(Get-QuotedMultipartName $Table) WHERE $(Get-QuotedName $Column.Trim([char[]]'[] ')) IS NOT NULL"
    }
    if ([string]::IsNullOrWhiteSpace($Database)) { $Database = 'master' }
    $dt = Invoke-ReadOnlyQuery -ConnInfo $ConnInfo -Database $Database -Sql $Query
    if ($dt.Columns.Count -lt 1) { throw 'Query returned no columns.' }
    $list = foreach ($r in $dt.Rows) { $v = ConvertFrom-DbValue $r[0]; if ($v) { ([string]$v).Trim() } }
    return @($list | Where-Object { $_ } | Sort-Object -Unique)
}

#endregion

if ($NoGui) { return }

#region ---------------------------------------------------------------- WinForms UI

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName Microsoft.VisualBasic
[System.Windows.Forms.Application]::EnableVisualStyles()

$script:Settings = Get-Settings
$script:LastResult = $null
$script:DbItems = @()

function New-Ctl {
    param([string]$Type, [hashtable]$Props, $Parent)
    $c = New-Object "System.Windows.Forms.$Type"
    foreach ($k in $Props.Keys) { $c.$k = $Props[$k] }
    if ($Parent) { $Parent.Controls.Add($c) }
    return $c
}
function Pt([int]$x, [int]$y) { New-Object System.Drawing.Point ($x, $y) }
function Sz([int]$w, [int]$h) { New-Object System.Drawing.Size ($w, $h) }

$form = New-Ctl Form @{ Text = "SQL User Permission Compare  (READ-ONLY)  v$($script:AppVersion)"; Size = (Sz 1400 900); StartPosition = 'CenterScreen'; MinimumSize = (Sz 1200 760); Font = (New-Object System.Drawing.Font('Segoe UI', 9)) } $null

$split = New-Ctl SplitContainer @{ Dock = 'Fill'; Orientation = 'Horizontal'; FixedPanel = 'Panel1' } $form
$form.add_Shown({ try { $split.SplitterDistance = 366 } catch { } })
$top = $split.Panel1

# ---- 1. Servers
$gSrv = New-Ctl GroupBox @{ Text = '1. Servers  (Reference = source of truth, e.g. PROD.  Target = gets changed, e.g. DEV)'; Location = (Pt 8 4); Size = (Sz 600 186) } $top
New-Ctl Label @{ Text = 'Reference server (source of truth):'; Location = (Pt 10 22); AutoSize = $true } $gSrv | Out-Null
$cmbRef = New-Ctl ComboBox @{ Location = (Pt 10 40); Size = (Sz 300 23); DropDownStyle = 'DropDown'; AutoCompleteMode = 'SuggestAppend'; AutoCompleteSource = 'ListItems' } $gSrv
$chkRefProd = New-Ctl CheckBox @{ Text = 'PROD'; Location = (Pt 318 41); AutoSize = $true; ForeColor = [System.Drawing.Color]::DarkRed } $gSrv
New-Ctl Label @{ Text = 'Auth:'; Location = (Pt 10 70); AutoSize = $true } $gSrv | Out-Null
$cmbRefAuth = New-Ctl ComboBox @{ Location = (Pt 48 66); Size = (Sz 80 23); DropDownStyle = 'DropDownList' } $gSrv
[void]$cmbRefAuth.Items.AddRange(@('Windows','SQL')); $cmbRefAuth.SelectedIndex = 0
New-Ctl Label @{ Text = 'User:'; Location = (Pt 138 70); AutoSize = $true } $gSrv | Out-Null
$txtRefUser = New-Ctl TextBox @{ Location = (Pt 175 66); Size = (Sz 130 23); Enabled = $false } $gSrv
New-Ctl Label @{ Text = 'Pwd:'; Location = (Pt 312 70); AutoSize = $true } $gSrv | Out-Null
$txtRefPwd = New-Ctl TextBox @{ Location = (Pt 345 66); Size = (Sz 130 23); UseSystemPasswordChar = $true; Enabled = $false } $gSrv

New-Ctl Label @{ Text = 'Target server (will be changed by the script you run):'; Location = (Pt 10 100); AutoSize = $true } $gSrv | Out-Null
$cmbTgt = New-Ctl ComboBox @{ Location = (Pt 10 118); Size = (Sz 300 23); DropDownStyle = 'DropDown'; AutoCompleteMode = 'SuggestAppend'; AutoCompleteSource = 'ListItems' } $gSrv
$chkTgtProd = New-Ctl CheckBox @{ Text = 'PROD'; Location = (Pt 318 119); AutoSize = $true; ForeColor = [System.Drawing.Color]::DarkRed } $gSrv
New-Ctl Label @{ Text = 'Auth:'; Location = (Pt 10 150); AutoSize = $true } $gSrv | Out-Null
$cmbTgtAuth = New-Ctl ComboBox @{ Location = (Pt 48 146); Size = (Sz 80 23); DropDownStyle = 'DropDownList' } $gSrv
[void]$cmbTgtAuth.Items.AddRange(@('Windows','SQL')); $cmbTgtAuth.SelectedIndex = 0
New-Ctl Label @{ Text = 'User:'; Location = (Pt 138 150); AutoSize = $true } $gSrv | Out-Null
$txtTgtUser = New-Ctl TextBox @{ Location = (Pt 175 146); Size = (Sz 130 23); Enabled = $false } $gSrv
New-Ctl Label @{ Text = 'Pwd:'; Location = (Pt 312 150); AutoSize = $true } $gSrv | Out-Null
$txtTgtPwd = New-Ctl TextBox @{ Location = (Pt 345 146); Size = (Sz 130 23); UseSystemPasswordChar = $true; Enabled = $false } $gSrv
$btnSwap = New-Ctl Button @{ Text = 'Swap ref/target'; Location = (Pt 485 78); Size = (Sz 105 50) } $gSrv

# ---- 2. Server list
$gList = New-Ctl GroupBox @{ Text = '2. Server list (central inventory, cached locally)'; Location = (Pt 8 194); Size = (Sz 600 166) } $top
New-Ctl Label @{ Text = 'Central server:'; Location = (Pt 10 22); AutoSize = $true } $gList | Out-Null
$txtCenSrv = New-Ctl TextBox @{ Location = (Pt 105 19); Size = (Sz 180 23) } $gList
New-Ctl Label @{ Text = 'Admin DB:'; Location = (Pt 295 22); AutoSize = $true } $gList | Out-Null
$txtCenDb = New-Ctl TextBox @{ Location = (Pt 360 19); Size = (Sz 130 23) } $gList
New-Ctl Label @{ Text = 'Table:'; Location = (Pt 10 50); AutoSize = $true } $gList | Out-Null
$txtCenTbl = New-Ctl TextBox @{ Location = (Pt 105 47); Size = (Sz 180 23) } $gList
New-Ctl Label @{ Text = 'Column:'; Location = (Pt 295 50); AutoSize = $true } $gList | Out-Null
$txtCenCol = New-Ctl TextBox @{ Location = (Pt 360 47); Size = (Sz 130 23) } $gList
New-Ctl Label @{ Text = 'or SELECT query:'; Location = (Pt 10 78); AutoSize = $true } $gList | Out-Null
$txtCenQry = New-Ctl TextBox @{ Location = (Pt 105 75); Size = (Sz 385 62); Multiline = $true; ScrollBars = 'Vertical'; AcceptsReturn = $true; MaxLength = 0; WordWrap = $true; Font = (New-Object System.Drawing.Font('Consolas', 9)) } $gList
$txtCenQry.Size = (Sz 385 62)
$btnLoadCentral = New-Ctl Button @{ Text = 'Load from central'; Location = (Pt 498 17); Size = (Sz 94 52) } $gList
$btnManual = New-Ctl Button @{ Text = 'Add manually...'; Location = (Pt 498 73); Size = (Sz 94 27) } $gList
$lblCache = New-Ctl Label @{ Text = 'Cache: (none)'; Location = (Pt 10 142); Size = (Sz 480 18); ForeColor = [System.Drawing.Color]::DimGray } $gList
$btnClearCache = New-Ctl Button @{ Text = 'Clear cache'; Location = (Pt 498 110); Size = (Sz 94 27) } $gList

# ---- 3. Login / options
$gOpt = New-Ctl GroupBox @{ Text = '3. Login and options'; Location = (Pt 616 4); Size = (Sz 340 356) } $top
New-Ctl Label @{ Text = 'Login on reference:'; Location = (Pt 10 24); AutoSize = $true } $gOpt | Out-Null
$txtLoginRef = New-Ctl TextBox @{ Location = (Pt 150 21); Size = (Sz 180 23); Text = 'ssisuser' } $gOpt
New-Ctl Label @{ Text = 'Login on target (blank=same):'; Location = (Pt 10 52); AutoSize = $true } $gOpt | Out-Null
$txtLoginTgt = New-Ctl TextBox @{ Location = (Pt 180 49); Size = (Sz 150 23) } $gOpt
$chkRolePerms = New-Ctl CheckBox @{ Text = 'Compare permissions of user-defined roles it is in'; Location = (Pt 10 80); Size = (Sz 325 20); Checked = $true } $gOpt
$chkRevokes = New-Ctl CheckBox @{ Text = 'Script REVOKE for extras on target (commented out)'; Location = (Pt 10 102); Size = (Sz 325 20); Checked = $true } $gOpt
$chkSsis = New-Ctl CheckBox @{ Text = 'Compare SSISDB catalog folder/project permissions'; Location = (Pt 10 124); Size = (Sz 325 20); Checked = $true } $gOpt
$chkHash = New-Ctl CheckBox @{ Text = 'Copy SQL login password hash + SID (CONTROL SERVER)'; Location = (Pt 10 146); Size = (Sz 325 20); Checked = $false } $gOpt
$chkEncrypt = New-Ctl CheckBox @{ Text = 'Encrypt connection'; Location = (Pt 10 172); Size = (Sz 160 20) } $gOpt
$chkTrust = New-Ctl CheckBox @{ Text = 'Trust server certificate'; Location = (Pt 170 172); Size = (Sz 165 20); Checked = $true } $gOpt
$chkIntent = New-Ctl CheckBox @{ Text = 'ApplicationIntent=ReadOnly (AG listener)'; Location = (Pt 10 194); Size = (Sz 325 20) } $gOpt
$lblGuard = New-Ctl Label @{ Text = "READ-ONLY: this tool only runs validated SELECT statements inside a transaction that is always rolled back. It never runs the generated script."; Location = (Pt 10 218); Size = (Sz 322 44); ForeColor = [System.Drawing.Color]::DarkGreen } $gOpt
$btnCompare = New-Ctl Button @{ Text = 'COMPARE'; Location = (Pt 10 292); Size = (Sz 320 52); Font = (New-Object System.Drawing.Font('Segoe UI', 12, [System.Drawing.FontStyle]::Bold)); BackColor = [System.Drawing.Color]::LightSteelBlue } $gOpt

# ---- 4. Databases
$gDb = New-Ctl GroupBox @{ Text = '4. Databases'; Location = (Pt 964 4); Size = (Sz 410 356); Anchor = 'Top,Left,Right' } $top
$btnLoadDbs = New-Ctl Button @{ Text = 'Load databases'; Location = (Pt 10 20); Size = (Sz 110 27) } $gDb
$btnDbUser = New-Ctl Button @{ Text = 'On both servers'; Location = (Pt 124 20); Size = (Sz 115 27) } $gDb
$btnDbAll = New-Ctl Button @{ Text = 'All'; Location = (Pt 243 20); Size = (Sz 50 27) } $gDb
$btnDbNone = New-Ctl Button @{ Text = 'None'; Location = (Pt 297 20); Size = (Sz 50 27) } $gDb
$clbDbs = New-Ctl CheckedListBox @{ Location = (Pt 10 52); Size = (Sz 390 296); CheckOnClick = $true; Anchor = 'Top,Left,Right,Bottom'; Font = (New-Object System.Drawing.Font('Consolas', 9)) } $gDb

# ---- bottom tabs
$tabs = New-Ctl TabControl @{ Dock = 'Fill' } $split.Panel2
$tabCmp = New-Object System.Windows.Forms.TabPage 'Comparison'
$tabScr = New-Object System.Windows.Forms.TabPage 'Sync script (target)'
$tabLog = New-Object System.Windows.Forms.TabPage 'Log'
$tabs.TabPages.AddRange(@($tabCmp, $tabScr, $tabLog))

$pnlFilter = New-Ctl Panel @{ Dock = 'Top'; Height = 34 } $tabCmp
New-Ctl Label @{ Text = 'Show:'; Location = (Pt 6 9); AutoSize = $true } $pnlFilter | Out-Null
$cmbFilter = New-Ctl ComboBox @{ Location = (Pt 48 5); Size = (Sz 220 23); DropDownStyle = 'DropDownList' } $pnlFilter
[void]$cmbFilter.Items.AddRange(@('Differences only', 'All', $script:StatusMissing, $script:StatusBlocked, $script:StatusDiffers, $script:StatusExtra, $script:StatusMatch, $script:StatusInfo))
$cmbFilter.SelectedIndex = 0
New-Ctl Label @{ Text = 'Search:'; Location = (Pt 280 9); AutoSize = $true } $pnlFilter | Out-Null
$txtSearch = New-Ctl TextBox @{ Location = (Pt 330 5); Size = (Sz 240 23) } $pnlFilter
$btnCsv = New-Ctl Button @{ Text = 'Export CSV'; Location = (Pt 580 4); Size = (Sz 90 26) } $pnlFilter
$lblSummary = New-Ctl Label @{ Location = (Pt 680 9); Size = (Sz 680 20); Anchor = 'Top,Left,Right' } $pnlFilter

$grid = New-Ctl DataGridView @{ Dock = 'Fill'; ReadOnly = $true; AllowUserToAddRows = $false; AllowUserToDeleteRows = $false; SelectionMode = 'FullRowSelect'; AutoSizeColumnsMode = 'None'; RowHeadersVisible = $false } $tabCmp
$grid.BringToFront()

$pnlScr = New-Ctl Panel @{ Dock = 'Top'; Height = 34 } $tabScr
$btnCopy = New-Ctl Button @{ Text = 'Copy to clipboard'; Location = (Pt 6 4); Size = (Sz 120 26) } $pnlScr
$btnSave = New-Ctl Button @{ Text = 'Save .sql'; Location = (Pt 132 4); Size = (Sz 90 26) } $pnlScr
$lblScr = New-Ctl Label @{ Text = 'Output only - review and run it yourself in SSMS on the TARGET. This tool never executes it.'; Location = (Pt 232 9); AutoSize = $true; ForeColor = [System.Drawing.Color]::DarkRed } $pnlScr
$txtScript = New-Ctl RichTextBox @{ Dock = 'Fill'; ReadOnly = $true; WordWrap = $false; Font = (New-Object System.Drawing.Font('Consolas', 10)); BackColor = [System.Drawing.Color]::White } $tabScr
$txtScript.BringToFront()
$txtLog = New-Ctl TextBox @{ Dock = 'Fill'; Multiline = $true; ReadOnly = $true; ScrollBars = 'Both'; WordWrap = $false; Font = (New-Object System.Drawing.Font('Consolas', 9)) } $tabLog

$status = New-Ctl StatusStrip @{} $form
$statusLbl = New-Object System.Windows.Forms.ToolStripStatusLabel 'Ready. Nothing is ever written to any server.'
[void]$status.Items.Add($statusLbl)

# ---------- UI helpers
function Write-Log {
    param([string]$Message)
    $txtLog.AppendText(("[{0}] {1}`r`n" -f (Get-Date -Format 'HH:mm:ss'), $Message))
    $statusLbl.Text = $Message
    [System.Windows.Forms.Application]::DoEvents()
}

function Show-Error { param([string]$Message) [void][System.Windows.Forms.MessageBox]::Show($form, $Message, $script:AppName, 'OK', 'Error') }

function Set-Busy {
    param([bool]$Busy)
    $form.Cursor = if ($Busy) { [System.Windows.Forms.Cursors]::WaitCursor } else { [System.Windows.Forms.Cursors]::Default }
    foreach ($b in @($btnCompare, $btnLoadDbs, $btnLoadCentral)) { $b.Enabled = -not $Busy }
    [System.Windows.Forms.Application]::DoEvents()
}

function Update-ServerCombos {
    $refText = $cmbRef.Text; $tgtText = $cmbTgt.Text
    foreach ($c in @($cmbRef, $cmbTgt)) {
        $c.BeginUpdate(); $c.Items.Clear()
        foreach ($s in @($script:Settings.Servers)) { if ($s) { [void]$c.Items.Add($s) } }
        $c.EndUpdate()
    }
    $cmbRef.Text = $refText; $cmbTgt.Text = $tgtText
    $when = if ($script:Settings.ServersLoadedAt) { $script:Settings.ServersLoadedAt } else { 'never' }
    $lblCache.Text = "Cache: $(@($script:Settings.Servers).Count) servers, loaded $when  ($($script:CacheFile))"
}

function Get-ProdFlag { param([string]$Server) if ($Server -and $script:Settings.ProdFlags.ContainsKey($Server.ToLowerInvariant())) { return [bool]$script:Settings.ProdFlags[$Server.ToLowerInvariant()] } return (Test-LooksLikeProd $Server) }

function Get-ConnFromUi {
    param([ValidateSet('Ref','Tgt')][string]$Side)
    if ($Side -eq 'Ref') { $srv = $cmbRef.Text; $auth = $cmbRefAuth.Text; $u = $txtRefUser.Text; $pw = $txtRefPwd.Text }
    else { $srv = $cmbTgt.Text; $auth = $cmbTgtAuth.Text; $u = $txtTgtUser.Text; $pw = $txtTgtPwd.Text }
    if ([string]::IsNullOrWhiteSpace($srv)) { throw "Enter the $(if ($Side -eq 'Ref') { 'reference' } else { 'target' }) server." }
    $sec = $null
    if ($auth -eq 'SQL') {
        if ([string]::IsNullOrWhiteSpace($u)) { throw "Enter the SQL login for the $Side server." }
        $sec = New-Object System.Security.SecureString
        foreach ($ch in $pw.ToCharArray()) { $sec.AppendChar($ch) }
    }
    New-ConnectionInfo -Server $srv -Auth $auth -User $u -Password $sec -Encrypt $chkEncrypt.Checked -TrustServerCertificate $chkTrust.Checked -ReadOnlyIntent $chkIntent.Checked
}

function Get-OptionsFromUi {
    $refLogin = $txtLoginRef.Text.Trim()
    if (-not $refLogin) { throw 'Enter the login name to compare.' }
    $tgtLogin = $txtLoginTgt.Text.Trim(); if (-not $tgtLogin) { $tgtLogin = $refLogin }
    @{
        RefLogin = $refLogin; TargetLogin = $tgtLogin
        IncludeRolePerms = $chkRolePerms.Checked; IncludeRevokes = $chkRevokes.Checked
        IncludeSsis = $chkSsis.Checked; IncludeHash = $chkHash.Checked
        RefIsProd = $chkRefProd.Checked; TargetIsProd = $chkTgtProd.Checked
    }
}

function Confirm-ProdFlags {
    # asks explicitly when a server name looks like PROD but is not ticked
    foreach ($pair in @(@($cmbRef, $chkRefProd, 'Reference'), @($cmbTgt, $chkTgtProd, 'Target'))) {
        $name = $pair[0].Text; $chk = $pair[1]
        if (-not $chk.Checked -and (Test-LooksLikeProd $name)) {
            $a = [System.Windows.Forms.MessageBox]::Show($form, "$($pair[2]) server [$name] looks like a PRODUCTION server but the PROD box is not ticked.`r`n`r`nIs it production?", 'Confirm production', 'YesNoCancel', 'Warning')
            if ($a -eq 'Cancel') { return $false }
            if ($a -eq 'Yes') { $chk.Checked = $true }
        }
    }
    if ($chkTgtProd.Checked) {
        $a = [System.Windows.Forms.MessageBox]::Show($form, "Target [$($cmbTgt.Text)] is PRODUCTION.`r`n`r`nThe comparison is read-only. The generated script will contain a PROD LOCK block and will not run until someone deliberately removes it.`r`n`r`nContinue?", 'Production target', 'OKCancel', 'Warning')
        if ($a -ne 'OK') { return $false }
    }
    return $true
}

function Update-Grid {
    if (-not $script:LastResult) { return }
    $dt = New-Object System.Data.DataTable
    foreach ($c in @('Status','Scope','Database','Grantee','Category','SecurableType','Securable','Permission','Reference','Target','Note')) { [void]$dt.Columns.Add($c) }
    $f = $cmbFilter.Text; $q = $txtSearch.Text.Trim()
    foreach ($r in $script:LastResult.Rows) {
        if ($f -eq 'Differences only' -and $r.Status -eq $script:StatusMatch) { continue }
        if ($f -notin @('All','Differences only') -and $r.Status -ne $f) { continue }
        if ($q) {
            $hay = "$($r.Database) $($r.Grantee) $($r.Category) $($r.Securable) $($r.Permission) $($r.Note)"
            if ($hay.IndexOf($q, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        }
        [void]$dt.Rows.Add($r.Status, $r.Scope, $r.Database, $r.Grantee, $r.Category, $r.SecurableType, $r.Securable, $r.Permission, $r.Reference, $r.Target, $r.Note)
    }
    $grid.DataSource = $dt
    $widths = @{ Status = 170; Scope = 95; Database = 110; Grantee = 110; Category = 95; SecurableType = 150; Securable = 240; Permission = 120; Reference = 90; Target = 90; Note = 520 }
    foreach ($col in $grid.Columns) { if ($widths.ContainsKey($col.Name)) { $col.Width = $widths[$col.Name] } }
    $all = $script:LastResult.Rows
    $lblSummary.Text = ("Missing: {0}   Blocked: {1}   Differs: {2}   Extra: {3}   Match: {4}   (showing {5})" -f
        @($all | Where-Object Status -eq $script:StatusMissing).Count, @($all | Where-Object Status -eq $script:StatusBlocked).Count,
        @($all | Where-Object Status -eq $script:StatusDiffers).Count, @($all | Where-Object Status -eq $script:StatusExtra).Count,
        @($all | Where-Object Status -eq $script:StatusMatch).Count, $dt.Rows.Count)
}

function Show-Script {
    param([string]$Text)
    $txtScript.Text = $Text
    # light highlighting of guard/lock and comments
    $txtScript.SuspendLayout()
    $i = 0
    foreach ($line in $txtScript.Text.Split("`n")) {
        $len = $line.Length
        if ($line -match '^\s*--') { $txtScript.Select($i, $len); $txtScript.SelectionColor = [System.Drawing.Color]::ForestGreen }
        if ($line -match 'PROD LOCK|EDIT LOCK|WRONG SERVER|WRONG DATABASE|BLOCKED') { $txtScript.Select($i, $len); $txtScript.SelectionColor = [System.Drawing.Color]::Crimson }
        $i += $len + 1
    }
    $txtScript.Select(0, 0)
    $txtScript.ResumeLayout()
}

# ---------- events
$cmbRefAuth.add_SelectedIndexChanged({ $txtRefUser.Enabled = $txtRefPwd.Enabled = ($cmbRefAuth.Text -eq 'SQL') })
$cmbTgtAuth.add_SelectedIndexChanged({ $txtTgtUser.Enabled = $txtTgtPwd.Enabled = ($cmbTgtAuth.Text -eq 'SQL') })
$cmbRef.add_TextChanged({ $chkRefProd.Checked = Get-ProdFlag $cmbRef.Text })
$cmbTgt.add_TextChanged({ $chkTgtProd.Checked = Get-ProdFlag $cmbTgt.Text })
$chkRefProd.add_Click({ if ($cmbRef.Text) { $script:Settings.ProdFlags[$cmbRef.Text.ToLowerInvariant()] = $chkRefProd.Checked } })
$chkTgtProd.add_Click({ if ($cmbTgt.Text) { $script:Settings.ProdFlags[$cmbTgt.Text.ToLowerInvariant()] = $chkTgtProd.Checked } })

$btnSwap.add_Click({
    $a = $cmbRef.Text; $cmbRef.Text = $cmbTgt.Text; $cmbTgt.Text = $a
    $a = $cmbRefAuth.SelectedIndex; $cmbRefAuth.SelectedIndex = $cmbTgtAuth.SelectedIndex; $cmbTgtAuth.SelectedIndex = $a
    $a = $txtRefUser.Text; $txtRefUser.Text = $txtTgtUser.Text; $txtTgtUser.Text = $a
    $a = $txtRefPwd.Text; $txtRefPwd.Text = $txtTgtPwd.Text; $txtTgtPwd.Text = $a
    if ($txtLoginTgt.Text.Trim()) { $a = $txtLoginRef.Text; $txtLoginRef.Text = $txtLoginTgt.Text; $txtLoginTgt.Text = $a }
})

$btnLoadCentral.add_Click({
    try {
        if ([string]::IsNullOrWhiteSpace($txtCenSrv.Text)) { throw 'Enter the central server.' }
        Set-Busy $true
        Write-Log "Loading server list from central [$($txtCenSrv.Text)] ..."
        $ci = New-ConnectionInfo -Server $txtCenSrv.Text -Encrypt $chkEncrypt.Checked -TrustServerCertificate $chkTrust.Checked
        $list = Get-ServersFromCentral -ConnInfo $ci -Database $txtCenDb.Text -Table $txtCenTbl.Text -Column $txtCenCol.Text -Query $txtCenQry.Text
        $script:Settings.Servers = @($list)
        $script:Settings.ServersLoadedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm')
        $script:Settings.Central = [pscustomobject]@{ Server = $txtCenSrv.Text; Database = $txtCenDb.Text; Table = $txtCenTbl.Text; Column = $txtCenCol.Text; Query = $txtCenQry.Text }
        Save-Settings $script:Settings
        Update-ServerCombos
        Write-Log "Loaded $(@($list).Count) servers (cached)."
    } catch { Write-Log "ERROR: $($_.Exception.Message)"; Show-Error $_.Exception.Message }
    finally { Set-Busy $false }
})

$btnManual.add_Click({
    $txt = [Microsoft.VisualBasic.Interaction]::InputBox('Server names separated by comma or semicolon:', 'Add servers', '')
    if ($txt) {
        $new = $txt -split '[,;\r\n]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
        $script:Settings.Servers = @(@($script:Settings.Servers) + $new | Sort-Object -Unique)
        Save-Settings $script:Settings
        Update-ServerCombos
    }
})

$btnClearCache.add_Click({
    $script:Settings.Servers = @(); $script:Settings.ServersLoadedAt = $null
    Save-Settings $script:Settings; Update-ServerCombos; Write-Log 'Server cache cleared.'
})

$btnLoadDbs.add_Click({
    try {
        Set-Busy $true
        $refC = Get-ConnFromUi Ref; $tgtC = Get-ConnFromUi Tgt
        Write-Log 'Loading database lists (read-only) ...'
        $refDbs = @(Get-DatabaseList $refC); $tgtDbs = @(Get-DatabaseList $tgtC)
        $refSet = @{}; foreach ($d in $refDbs) { $refSet[$d.Name.ToLowerInvariant()] = $d }
        $tgtSet = @{}; foreach ($d in $tgtDbs) { $tgtSet[$d.Name.ToLowerInvariant()] = $d }
        $names = @(@($refDbs | ForEach-Object Name) + @($tgtDbs | ForEach-Object Name) | Sort-Object -Unique)
        $script:DbItems = @(foreach ($n in $names) {
            [pscustomobject]@{ Name = $n; OnRef = $refSet.ContainsKey($n.ToLowerInvariant()); OnTgt = $tgtSet.ContainsKey($n.ToLowerInvariant()) }
        })
        $clbDbs.BeginUpdate(); $clbDbs.Items.Clear()
        foreach ($i in $script:DbItems) {
            $loc = if ($i.OnRef -and $i.OnTgt) { '' } elseif ($i.OnRef) { '(reference only)' } else { '(target only)' }
            [void]$clbDbs.Items.Add(('{0,-30} {1}' -f $i.Name, $loc).TrimEnd())
        }
        $clbDbs.EndUpdate()
        Write-Log "Loaded $($script:DbItems.Count) databases. Tick the ones to compare."
    } catch { Write-Log "ERROR: $($_.Exception.Message)"; Show-Error $_.Exception.Message }
    finally { Set-Busy $false }
})

$btnDbAll.add_Click({ for ($i = 0; $i -lt $clbDbs.Items.Count; $i++) { $clbDbs.SetItemChecked($i, $true) } })
$btnDbNone.add_Click({ for ($i = 0; $i -lt $clbDbs.Items.Count; $i++) { $clbDbs.SetItemChecked($i, $false) } })
$btnDbUser.add_Click({ for ($i = 0; $i -lt $clbDbs.Items.Count; $i++) { $clbDbs.SetItemChecked($i, ($script:DbItems[$i].OnRef -and $script:DbItems[$i].OnTgt)) } })

$btnCompare.add_Click({
    try {
        if ($cmbRef.Text.Trim() -ieq $cmbTgt.Text.Trim()) { throw 'Reference and target server are the same.' }
        if (-not (Confirm-ProdFlags)) { return }
        $refC = Get-ConnFromUi Ref; $tgtC = Get-ConnFromUi Tgt; $o = Get-OptionsFromUi
        $dbs = @(for ($i = 0; $i -lt $clbDbs.Items.Count; $i++) { if ($clbDbs.GetItemChecked($i)) { $script:DbItems[$i].Name } })
        if ($dbs.Count -eq 0) {
            $a = [System.Windows.Forms.MessageBox]::Show($form, 'No databases selected - compare server level only?', $script:AppName, 'YesNo', 'Question')
            if ($a -ne 'Yes') { return }
        }
        Set-Busy $true
        $tabs.SelectedTab = $tabLog
        Write-Log ("Compare {0} -> {1}, login {2} -> {3}, {4} database(s)" -f $refC.Server, $tgtC.Server, $o.RefLogin, $o.TargetLogin, $dbs.Count)
        $script:LastResult = Invoke-UserPermissionCompare -RefConn $refC -TgtConn $tgtC -Opt $o -Databases $dbs -Log { param($m) Write-Log $m }
        Update-Grid
        Show-Script $script:LastResult.Script
        $script:Settings.LastRef = $cmbRef.Text; $script:Settings.LastTgt = $cmbTgt.Text
        $script:Settings.RefLogin = $txtLoginRef.Text; $script:Settings.TargetLogin = $txtLoginTgt.Text
        foreach ($s in @($cmbRef.Text, $cmbTgt.Text)) { if ($s -and @($script:Settings.Servers) -notcontains $s) { $script:Settings.Servers = @(@($script:Settings.Servers) + $s | Sort-Object -Unique) } }
        Save-Settings $script:Settings
        Update-ServerCombos
        $tabs.SelectedTab = $tabCmp
    } catch { Write-Log "ERROR: $($_.Exception.Message)"; Show-Error $_.Exception.Message }
    finally { Set-Busy $false }
})

$cmbFilter.add_SelectedIndexChanged({ Update-Grid })
$txtSearch.add_TextChanged({ Update-Grid })

$grid.add_CellFormatting({
    param($src, $e)
    if ($e.RowIndex -lt 0) { return }
    $st = [string]$grid.Rows[$e.RowIndex].Cells['Status'].Value
    $color = switch ($st) {
        $script:StatusMissing { [System.Drawing.Color]::MistyRose }
        $script:StatusBlocked { [System.Drawing.Color]::LightCoral }
        $script:StatusDiffers { [System.Drawing.Color]::Moccasin }
        $script:StatusExtra   { [System.Drawing.Color]::LightYellow }
        $script:StatusInfo    { [System.Drawing.Color]::AliceBlue }
        default               { [System.Drawing.Color]::Honeydew }
    }
    $e.CellStyle.BackColor = $color
})

$btnCopy.add_Click({ if ($txtScript.Text) { [System.Windows.Forms.Clipboard]::SetText($txtScript.Text); Write-Log 'Script copied to clipboard.' } })

$btnSave.add_Click({
    if (-not $script:LastResult) { return }
    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.Filter = 'SQL script (*.sql)|*.sql'
    $safe = ($script:LastResult.TargetServerName -replace '[\\/:*?"<>|]', '_')
    $dlg.FileName = "PermSync_$($script:LastResult.Options.TargetLogin -replace '[\\/:*?"<>|]', '_')_to_$safe`_$(Get-Date -Format yyyyMMdd_HHmm).sql"
    if ($dlg.ShowDialog($form) -eq 'OK') { [System.IO.File]::WriteAllText($dlg.FileName, $txtScript.Text, [System.Text.Encoding]::UTF8); Write-Log "Saved $($dlg.FileName)" }
})

$btnCsv.add_Click({
    if (-not $script:LastResult) { return }
    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.Filter = 'CSV (*.csv)|*.csv'
    $dlg.FileName = "PermCompare_$(Get-Date -Format yyyyMMdd_HHmm).csv"
    if ($dlg.ShowDialog($form) -eq 'OK') {
        $script:LastResult.Rows | Select-Object Status, Scope, Database, Grantee, Category, SecurableType, Securable, Permission, Reference, Target, Note |
            Export-Csv -Path $dlg.FileName -NoTypeInformation -Encoding UTF8
        Write-Log "Exported $($dlg.FileName)"
    }
})

$form.add_FormClosing({ try { Save-Settings $script:Settings } catch { } })

# ---------- initial state from cache
$c = $script:Settings.Central
if ($c) { $txtCenSrv.Text = $c.Server; $txtCenDb.Text = $c.Database; $txtCenTbl.Text = $c.Table; $txtCenCol.Text = $c.Column; $txtCenQry.Text = $c.Query }
Update-ServerCombos
if ($script:Settings.LastRef) { $cmbRef.Text = $script:Settings.LastRef }
if ($script:Settings.LastTgt) { $cmbTgt.Text = $script:Settings.LastTgt }
if ($script:Settings.RefLogin) { $txtLoginRef.Text = $script:Settings.RefLogin }
if ($script:Settings.TargetLogin) { $txtLoginTgt.Text = $script:Settings.TargetLogin }

[void]$form.ShowDialog()
$form.Dispose()

#endregion
