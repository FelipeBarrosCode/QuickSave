# Restore paths

Choose an existing destination and review the folders shown inside it. A recognized save, configuration or data folder can move to its matching local location **inside** that destination. If the location falls outside the chosen folder, QuickSave uses its ordinary export layout. Older backups without authenticated root layouts keep their deterministic export paths.

In **Restore options**, enter a relative subfolder such as `Game/Saves` for a single data root. When browsing files, select one regular file to give it a new path such as `Profiles/slot-1.sav` within that root. Use `/` between components. Preview does not create directories. Review the resulting paths and conflicts before confirming. A retry uses the original approved plan.

After a successful restore, local corrections are encrypted with a repository-specific key and tied to the destination directory identity. The workspace retains at most 128 corrections. A subsequent capture of the same application instance and root can carry a recognized portable location; full approved-scope captures can also carry exact single-file corrections for future individual restores. Arbitrary export folders and device identities stay local. Transferring a correction requires a new backup; previous revisions are immutable.

Cross-platform rules currently recognize Stardew Valley and Terraria save layouts by Steam ID. They do not establish that a program built for another operating system will run.
