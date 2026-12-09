# SQL-Security

SQL Server security scripts and notes, consolidated from separate repositories. Each folder is one former repo, with its full commit history preserved.

## Logins and users
| Folder | What it covers |
|---|---|
| [revlogin](revlogin) | sp_help_revlogin: script out logins with SIDs and passwords for transfer |
| [post-migration-synchronize-user-and-login](post-migration-synchronize-user-and-login) | Re-link database users to logins after a migration |
| [sp_FindOrphanedUser](sp_FindOrphanedUser) | Find orphaned users |
| [Orphaned-users-auto-fix](Orphaned-users-auto-fix) | Automatically fix orphaned users |
| [Orphanuser-automation](Orphanuser-automation) | Orphaned user automation |
| [drop-all-logins-except](drop-all-logins-except) | Drop all logins except a keep-list |
| [SERVER-TRIGGER-FOR-LOGINS-CREATE-DROP-ALTER-](SERVER-TRIGGER-FOR-LOGINS-CREATE-DROP-ALTER-) | Server and database DDL triggers to track login and schema changes |
| [cmd-create-user-in-single-user-mode-with-sysadmin-role](cmd-create-user-in-single-user-mode-with-sysadmin-role) | Regain sysadmin access via single-user mode |
| [AD-account-lockout-or-passwordexpired](AD-account-lockout-or-passwordexpired) | Check AD account lockout and password expiry |
| [Deny-Disable-Kill-connection](Deny-Disable-Kill-connection) | Deny, disable or kill a login's connections |

## Roles, permissions and ownership
| Folder | What it covers |
|---|---|
| [Custom-Roles](Custom-Roles) | Creating custom database roles |
| [Grant-revoke-dbo](Grant-revoke-dbo) | Grant and revoke db_owner |
| [dbowner](dbowner) | Database owner and sysadmin checks |
| [DBOwner-and-changing-owner-to-SA](DBOwner-and-changing-owner-to-SA) | Find database owners and change them to `sa` |
| [Permission-from-permission-manager](Permission-from-permission-manager) | Permission manager and permission tracking |
| [DB-extract-permission-for-new-server](DB-extract-permission-for-new-server) | Extract logins, roles and permissions for migration |
| [Database_extract_permission_for_new_server](Database_extract_permission_for_new_server) | Extract database permissions for a new server |
| [User-permission-compare-winform](User-permission-compare-winform) | WinForms tool (read-only) to compare a login's server, database, schema, object and SSISDB permissions between two servers and generate a guarded sync script |

## Encryption and data protection
| Folder | What it covers |
|---|---|
| [Tde](Tde) | TDE: certificates, automated certificate backup, setup and teardown samples |
| [TDE-transparent-database-encryption](TDE-transparent-database-encryption) | Enabling TDE and installing a TLS certificate |
| [Automating-Dynamic-Data-Masking-DDM-](Automating-Dynamic-Data-Masking-DDM-) | Identify PII and apply, show or drop Dynamic Data Masking |

## Network and connectivity
| Folder | What it covers |
|---|---|
| [SSL-error-troubleshooting](SSL-error-troubleshooting) | SSL/TLS handshake failure after migration |
| [firewall](firewall) | Endpoint checks and Windows firewall rules (e.g. AG port 5022) |
| [Security-Firewall-in-Azure-SQL-Database](Security-Firewall-in-Azure-SQL-Database) | Azure SQL Database firewall rules |
