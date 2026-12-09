# SqlUserPermCompare

A PowerShell WinForms tool that compares one SQL Server login (for example `ssisuser`) between two servers and generates a T-SQL script that makes the target match the reference. The tool is read-only: it never changes either server and never runs the script it produces.

Typical use: Reference = **PROD** (the source of truth), Target = **DEV** (the server to bring in line).

## What it compares

| Level | Items |
|---|---|
| Server | Login exists, type, enabled/disabled, default database, CHECK_POLICY/CHECK_EXPIRATION, SID, server role membership, server permissions (CONNECT SQL, VIEW SERVER STATE, IMPERSONATE LOGIN, endpoints, ...) |
| Database | User exists, login mapping (orphaned or wrong mapping), default schema, database role membership |
| Permissions | Database-wide (CONNECT, EXECUTE, VIEW DEFINITION ...), schema, object (tables, views, procedures, functions, synonyms, sequences), column-level, types, XML schema collections, assemblies, certificates/keys, Service Broker, full-text catalogs. GRANT vs GRANT WITH GRANT OPTION vs DENY are compared too. |
| Roles (optional) | Permissions granted to user-defined roles the user belongs to |
| SSISDB (optional) | SSIS catalog folder / project / environment permissions |

Every row is one of these statuses:

- **Missing in Target**: present on the reference, absent on the target. The script includes the statement that fixes it.
- **BLOCKED - Missing in Target**: the permission can't be granted because the securable itself is missing on the target (a table, procedure, schema, role, SSIS project, or the whole database). The note names the missing object, and the statement is written commented out.
- **State Differs**: for example DENY on one side and GRANT on the other.
- **Extra in Target**: present on the target only. The REVOKE or DROP MEMBER statement is written commented out.
- **Match** / **Info**

## Guardrails

**The tool itself is read-only:**
- Every query passes `Assert-ReadOnlySql`. A query must be a single `SELECT`/`WITH` statement. Any statement that writes, defines objects, or changes permissions is rejected, including `INSERT/UPDATE/DELETE/MERGE/DROP/ALTER/CREATE/GRANT/REVOKE/DENY/EXEC/INTO/USE/SET/DECLARE/BACKUP/DBCC/OPENROWSET/...` and multiple statements. Comments, string literals and `[identifiers]` can't be used to slip a keyword past the check. The custom central-server query goes through the same check.
- Every query runs inside a transaction that is always rolled back.
- `Invoke-ReadOnlyQuery` is the only function that talks to SQL Server, and nothing passes it the generated script.
- Connections show up in sessions and audits as `SqlUserPermCompare (read-only)`.
- The compare stops if the reference and target resolve to the same instance.

**The generated script has its own guards:**
- **Wrong-server guard:** the script stops with `SET NOEXEC ON` unless `SERVERPROPERTY('ServerName')` equals the target name captured during the compare. That is the real instance name, not an alias you may have typed.
- **Wrong-database guard:** follows every `USE`.
- **PROD LOCK:** when the target is ticked as **PROD**, a lock block stops the whole script until someone deliberately deletes it. If a server name looks like prod (`prd`, `prod`, `production`, `live`) and isn't ticked, the tool asks before comparing.
- **EDIT LOCK:** when a SQL login must be created and no password hash was copied, the script is locked until the `<<SET_PASSWORD_HERE>>` placeholder is replaced and the lock block deleted.
- **Object grants:** these are wrapped in `IF OBJECT_ID(...) IS NOT NULL` or `COL_LENGTH(...)`, so an object that is missing at run time is skipped with a `SKIPPED:` message instead of failing.
- **No DROP:** the script never generates `DROP LOGIN` or `DROP USER`. Removals for extras are always commented out.

## Requirements

- Windows PowerShell 5.1, or PowerShell 7 on Windows
- On both servers, the account running the tool needs **VIEW ANY DEFINITION** (or sysadmin) so the catalog views show every row. Without it, rows are hidden and show up as false differences. The tool logs a warning when the permission is missing.
- Reading SSISDB catalog permissions needs `ssis_admin` or sysadmin.
- Copying a SQL login password hash (optional, off by default) needs CONTROL SERVER on the reference.

## Usage

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\SqlUserPermCompare.ps1
```

1. **Servers:** pick or type the Reference (for example PROD) and Target (for example DEV) servers, and tick **PROD** where it applies. Windows or SQL authentication can be set per server.
2. **Server list:** fill the server list in one of three ways:
   - Load it from a central server by giving the server, admin database, table and column, for example `dbo.ServerInventory` / `ServerName`.
   - Give your own `SELECT` query (multi-line is fine); the first column is used.
   - Add server names manually.

   The list is cached in `%LOCALAPPDATA%\SqlUserPermCompare\settings.json`, together with the PROD ticks you set per server.
3. **Login and options:** the login is `ssisuser` by default. If the login name differs on the target (for example `PRODDOM\svc` and `DEVDOM\svc`), put the target name in *Login on target*.
4. **Databases:** click **Load databases** to list the databases from both servers (one quick query per server), then tick the ones to compare. **On both servers** ticks the databases that exist on both.
5. Click **COMPARE**, then review the **Comparison** tab (filter, search, export to CSV) and the **Sync script** tab (copy or save as `.sql`).
6. Open the script in SSMS, connect to the **target**, review it, and run it yourself.

## Tests

The tests run offline and don't need SQL Server. They need `pwsh` (PowerShell 7), on Windows or Linux:

```powershell
pwsh -File .\tests\Test-SqlUserPermCompare.ps1 -ShowScript
```

They check that every built-in catalog query passes the read-only guard, that a list of write and attack statements is rejected, and that a mocked PROD-to-DEV comparison produces the expected statements, blocked items, guards and locks. `samples/Sample-SyncScript.sql` is the script produced by that test.
