/*==========================================================================================
  LOGIN / USER PERMISSION SYNC SCRIPT  -  GENERATED, REVIEW BEFORE RUNNING
------------------------------------------------------------------------------------------
  Generated   : 2026-12-09 12:16:33 by tester on box
  Tool        : SqlUserPermCompare v1.0.0  (read-only; the tool never runs this script)
  Reference   : PRODSQL01 [PROD]  (source of truth - NOT changed)
  Target      : DEVSQL01 [PROD]  (this script changes ONLY the target)
  Login       : ssisuser (reference)  ->  ssisuser (target)
  Databases   : ETL, SSISDB, Sales

  >>> RUN ONLY ON SERVER: DEVSQL01 <<<
  A guard below stops the whole script (SET NOEXEC ON) on any other server.

  Summary     : Missing in target = 8, State differs = 2,
                BLOCKED (securable missing on target) = 6 (commented out),
                Extra on target = 2 (REVOKE commented out), Matching = 5

  Legend      : Lines starting with -- are NOT executed. BLOCKED items list what is missing on the
                target (table, procedure, schema, role, database ...). Deploy those first, then
                uncomment the matching statements.
==========================================================================================*/
SET NOEXEC OFF;
SET NOCOUNT ON;
GO

/* ---------- WRONG-SERVER GUARD (do not remove) ---------- */
DECLARE @this_server nvarchar(256) = CONVERT(nvarchar(256), SERVERPROPERTY('ServerName'));
IF UPPER(@this_server) <> UPPER(N'DEVSQL01')
BEGIN
    RAISERROR(N'*** WRONG SERVER *** This script is only for [%s] but you are connected to [%s]. NOTHING will be executed.', 16, 1, N'DEVSQL01', @this_server) WITH NOWAIT;
    SET NOEXEC ON;
END
ELSE
    PRINT N'Server check passed: ' + @this_server;
GO
/* ==================== PROD LOCK ====================
   The target [DEVSQL01] was ticked as PRODUCTION when this script was generated.
   This block stops execution of the WHOLE script on purpose.
   To run it: get the change approved, then DELETE everything between the
   PROD LOCK START and PROD LOCK END markers below and run again.
   ==================================================== */
-- >>> PROD LOCK START (delete from here ...)
RAISERROR(N'PROD LOCK: target [DEVSQL01] is flagged as PRODUCTION. Nothing was executed. Remove the PROD LOCK block only after review/change approval.', 16, 1) WITH NOWAIT;
SET NOEXEC ON;
-- <<< PROD LOCK END (... to here)
GO

/*==================== SERVER LEVEL on [DEVSQL01] ====================*/
USE [master];
GO
-- [BLOCKED - Missing in Target] Server role [ssis_monitor] DOES NOT EXIST on target server. Create it first.
-- CREATE SERVER ROLE [ssis_monitor];
-- ALTER SERVER ROLE [ssis_monitor] ADD MEMBER [ssisuser];

-- [Missing in Target] Server (server) : VIEW SERVER STATE (GRANT)
GRANT VIEW SERVER STATE TO [ssisuser];

GO

/*==================== DATABASE [ETL] on [DEVSQL01] ====================*/
USE [ETL];
GO
IF DB_NAME() <> N'ETL'
BEGIN
    RAISERROR(N'*** WRONG DATABASE *** expected [%s]. Execution stopped.', 16, 1, N'ETL') WITH NOWAIT;
    SET NOEXEC ON;
END
GO
-- [Missing in Target] Role etl_exec membership
-- NOTE: Role [etl_exec] DOES NOT EXIST in database [ETL] on [DEVSQL01] - script creates it. Its permissions are scripted in the role section.
CREATE ROLE [etl_exec] AUTHORIZATION [dbo];
ALTER ROLE [etl_exec] ADD MEMBER [ssisuser];

-- [Missing in Target] Table dbo.Customers (Email) : UPDATE (GRANT)
IF COL_LENGTH(N'[dbo].[Customers]', N'Email') IS NOT NULL
    GRANT UPDATE ON OBJECT::[dbo].[Customers] ([Email]) TO [ssisuser];
ELSE
    PRINT N'SKIPPED: [dbo].[Customers] column [Email] not found in database [ETL].';

-- [State Differs] Function dbo.fn_Secret : EXECUTE  (ref: DENY, target: GRANT)
IF OBJECT_ID(N'[dbo].[fn_Secret]') IS NOT NULL
    DENY EXECUTE ON OBJECT::[dbo].[fn_Secret] TO [ssisuser];
ELSE
    PRINT N'SKIPPED: [dbo].[fn_Secret] not found in database [ETL].';

-- [BLOCKED - Missing in Target] Table dbo.OrdersArchive : SELECT
-- Table dbo.OrdersArchive (USER_TABLE) DOES NOT EXIST in target database [ETL] on [DEVSQL01]. Deploy/create it first, then grant.
-- GRANT SELECT ON OBJECT::[dbo].[OrdersArchive] TO [ssisuser];

-- [Missing in Target] Procedure dbo.usp_LoadOrders : EXECUTE (GRANT)
IF OBJECT_ID(N'[dbo].[usp_LoadOrders]') IS NOT NULL
    GRANT EXECUTE ON OBJECT::[dbo].[usp_LoadOrders] TO [ssisuser];
ELSE
    PRINT N'SKIPPED: [dbo].[usp_LoadOrders] not found in database [ETL].';

-- [State Differs] View rpt.vSales : SELECT  (ref: GRANT w/ GRANT OPTION, target: GRANT)
IF OBJECT_ID(N'[rpt].[vSales]') IS NOT NULL
    GRANT SELECT ON OBJECT::[rpt].[vSales] TO [ssisuser] WITH GRANT OPTION;
ELSE
    PRINT N'SKIPPED: [rpt].[vSales] not found in database [ETL].';

-- [Missing in Target] Schema stage : EXECUTE (GRANT)
GRANT EXECUTE ON SCHEMA::[stage] TO [ssisuser];

-- [BLOCKED - Missing in Target] Schema etl : EXECUTE
-- Schema etl (SCHEMA) DOES NOT EXIST in target database [ETL] on [DEVSQL01]. Deploy/create it first, then grant.
-- GRANT EXECUTE ON SCHEMA::[etl] TO [etl_exec];

-- [Extra in Target] Role db_datawriter membership exists on target only. Uncomment to remove:
-- ALTER ROLE [db_datawriter] DROP MEMBER [ssisuser];

-- [Extra in Target] Table dbo.Customers : DELETE (GRANT) - not in reference. Uncomment to remove:
-- REVOKE DELETE ON OBJECT::[dbo].[Customers] FROM [ssisuser];

GO

/*==================== DATABASE [SSISDB] on [DEVSQL01] ====================*/
USE [SSISDB];
GO
IF DB_NAME() <> N'SSISDB'
BEGIN
    RAISERROR(N'*** WRONG DATABASE *** expected [%s]. Execution stopped.', 16, 1, N'SSISDB') WITH NOWAIT;
    SET NOEXEC ON;
END
GO
-- [Missing in Target] User ssisuser in [SSISDB]
CREATE USER [ssisuser] FOR LOGIN [ssisuser] WITH DEFAULT_SCHEMA = [dbo];

-- [Missing in Target] Folder [Finance] : READ (GRANT)
DECLARE @pid int = DATABASE_PRINCIPAL_ID(N'ssisuser'), @oid bigint;
SELECT @oid = f.folder_id FROM catalog.folders AS f WHERE f.name = N'Finance';
IF @pid IS NULL OR @oid IS NULL
    PRINT N'SKIPPED: user or SSIS object Folder [Finance] not found in SSISDB.';
ELSE
    EXEC catalog.grant_permission @object_type = 1, @object_id = @oid, @principal_id = @pid, @permission_type = 1;
GO
-- [Missing in Target] Project [Finance]\[GL_Load] : EXECUTE (GRANT)
DECLARE @pid int = DATABASE_PRINCIPAL_ID(N'ssisuser'), @oid bigint;
SELECT @oid = p.project_id FROM catalog.projects AS p JOIN catalog.folders AS f ON f.folder_id = p.folder_id WHERE f.name = N'Finance' AND p.name = N'GL_Load';
IF @pid IS NULL OR @oid IS NULL
    PRINT N'SKIPPED: user or SSIS object Project [Finance]\[GL_Load] not found in SSISDB.';
ELSE
    EXEC catalog.grant_permission @object_type = 2, @object_id = @oid, @principal_id = @pid, @permission_type = 3;
GO
-- [BLOCKED - Missing in Target] Project [HR]\[Payroll] DOES NOT EXIST in SSISDB on target - deploy it first.
-- DECLARE @pid int = DATABASE_PRINCIPAL_ID(N'ssisuser'), @oid bigint;
-- SELECT @oid = p.project_id FROM catalog.projects AS p JOIN catalog.folders AS f ON f.folder_id = p.folder_id WHERE f.name = N'HR' AND p.name = N'Payroll';
-- IF @pid IS NULL OR @oid IS NULL
--     PRINT N'SKIPPED: user or SSIS object Project [HR]\[Payroll] not found in SSISDB.';
-- ELSE
--     EXEC catalog.grant_permission @object_type = 2, @object_id = @oid, @principal_id = @pid, @permission_type = 3;
-- GO
GO

/*==================== DATABASE [Sales] on [DEVSQL01] ====================*/
-- [BLOCKED - Missing in Target] Database [Sales] DOES NOT EXIST (or is not accessible) on target [DEVSQL01]. Cannot open database "Sales"

/* End of script. If a WRONG SERVER / WRONG DATABASE / PROD LOCK / EDIT LOCK error appeared above,
   NOTHING after it was executed. The next line restores normal execution for this session. */
SET NOEXEC OFF;
GO
