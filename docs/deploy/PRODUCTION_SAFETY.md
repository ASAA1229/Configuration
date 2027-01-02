# Production safety: owner steps

The code for encrypted backups, the security settings, break-glass and the live check is in the repository. Nothing on this page has been done on the live server. Do the parts in this order. Commands marked VM run on the Oracle server in `/opt/asaa/configuration/deploy/oracle`; the others run on your own computer in a clone of this repository (Git Bash on Windows).

## 1. Deploy

1. VM: `./backup.sh`
2. Your computer: `git fetch origin && deploy/oracle/ship.sh origin/main`
3. `node deploy/ops/check-live-commit.mjs` says which commit is live.

No security setting changes with the new version. Migration `006` adds three tables. Until part 2 is done, Monitoring > Health shows "Needs attention: Backups". That is correct, and the server keeps working.

If `REQUIRE_PLATFORM_MFA=true` is already set, administrators without an employee record are asked to set up an authenticator at their next visit. With `MFA_SOURCE=keycloak` their sign-in token must carry `amr` with `otp` or `mfa`; if it does not, use break-glass (part 4).

## 2. Encrypted daily backups

### Create the key (your computer, once)

```sh
read -rs BACKUP_KEY_PASSPHRASE && export BACKUP_KEY_PASSPHRASE     # type a passphrase, then Enter
node deploy/oracle/backup-crypto.mjs keygen ~/asaa-config-backup-private.pem
unset BACKUP_KEY_PASSPHRASE
```

It prints the line `BACKUP_PUBLIC_KEY=...`, which is not a secret. The private key file and its passphrase are. Keep the file in a password manager and one more safe place, never on the server and never in the folder that holds the backups. **Without it no backup can be opened.**

### Turn it on (VM)

1. Add the `BACKUP_PUBLIC_KEY=...` line to `.env`, then `docker compose up -d`.
2. `./backup.sh` must end with a name like `20261230T031700Z.cfgbak` and without a warning.
3. `./install-backup-cron.sh` runs it every day at 03:17 and keeps 14. The log is `~/config-backup.log`.

Plain backups made before this stay in the volume until 14 newer ones exist. They hold the signing key without encryption. The file `.env` is not in any backup: keep its values elsewhere.

### Take a copy off the server (choose one)

**Upload after each backup.** Works while your computer is off. Any place that accepts an HTTPS `PUT` works. With Oracle Object Storage (check that the bucket stays in the Always Free allowance): create a private bucket, then a pre-authenticated request for the bucket with access "Permit object writes" only, and an expiry date you note in your calendar. Put its address in `.env` as `BACKUP_UPLOAD_URL=...`, then `docker compose up -d` and `./backup.sh`, which must say "copied off the server". The address is a secret, although it can only add files. Add a lifecycle rule to delete objects after, for example, 90 days: the server cannot delete them. The bucket is off the server but in the same Oracle account.

**Pull to your computer.** `deploy/oracle/pull-backup.sh ~/config-backups` copies the newest backup with your SSH key, checks it and keeps 30. Run it at least every three days, by hand or from your own scheduler.

### When something stops

The server reports a backup that is missing, failed, older than 26 hours (`BACKUP_MAX_AGE_HOURS`), not encrypted, or not copied off the server for three times that long. You see it in Monitoring > Health, in `/admin/status` and in `~/config-backup.log`. The daily workflow "Production live check" fails as well, and GitHub e-mails you. On the VM: `docker compose exec configuration node deploy/oracle/sqlite-backup.mjs check`.

### Restore test (your computer)

Do it once now and then every quarter. Take a backup from the bucket or from `~/config-backups`:

```sh
read -rs BACKUP_KEY_PASSPHRASE && export BACKUP_KEY_PASSPHRASE
node deploy/oracle/sqlite-backup.mjs restore-test ~/config-backups/<name>.cfgbak \
  --key-file ~/asaa-config-backup-private.pem --log ~/config-restore-tests.log
unset BACKUP_KEY_PASSPHRASE
```

It restores into a temporary folder, checks every file, the database, the whole audit chain and the signing keys, removes the folder again, and adds one line to the log. `"ok":true` is a pass.

### Real restore (VM)

Copy the private key to memory only, restore, and remove it:

```sh
scp -i ~/.ssh/asaa1229_oracle ~/asaa-config-backup-private.pem ubuntu@144.24.159.137:/dev/shm/key.pem   # your computer
read -rs BACKUP_KEY_PASSPHRASE && export BACKUP_KEY_PASSPHRASE                                           # VM, and the rest
./restore.sh <name>.cfgbak /dev/shm/key.pem
rm /dev/shm/key.pem; unset BACKUP_KEY_PASSPHRASE
```

The current files are kept aside as `*.pre-restore-<time>`. A backup from the bucket goes back into the volume first: `docker compose cp <name>.cfgbak configuration:/backups/`.

An encrypted backup proves that it is complete and unchanged. It does not prove who made it, so restore only files from your own bucket or folder.

## 3. Security settings

Monitoring > Health lists the three settings as the server applies them. All are off by default. Change them in `.env` on the VM, then `docker compose up -d`.

**`REQUIRE_PLATFORM_MFA=true`**, with `MFA_SOURCE` empty (Auth0 does not put `amr` in the token). Set up the authenticator before turning it on, so nobody is locked out:

1. Every administrator and helpdesk person opens the administrator dashboard > settings icon > Your sign-in, sets up an authenticator app and saves the recovery codes. This works while the setting is off, and also without an employee record.
2. Still there, sign out, sign in again and enter a code under "Verify". It must be accepted.
3. The sign-in token must carry a session id (`https://asaa1229/sid`, added by the Action in [AUTH0.md](AUTH0.md)). `GET /api/v1/me/sessions` lists your current session if it does.
4. Turn the setting on. From then on, anyone without an authenticator gets the set-up step directly after signing in, in the portal and in the dashboard; anyone with one enters a code once per session.

**`POLICY_APPROVAL_REQUIRED=true`** only when a second person has the `config-admin` role. With one administrator no policy could be changed.

**`AUTO_SUSPEND_ON_TAMPER=true`** suspends a device as soon as its agent reports a critical tamper event. An administrator approves it again under Devices.

## 4. Break-glass: no administrator can get in

You need SSH access to the VM. On the VM:

```sh
docker compose exec configuration node platform/server/cli-db.mjs accounts        # find your account ("subject")
docker compose exec configuration node platform/server/cli-db.mjs break-glass '<subject>' --reason "lost phone" --minutes 30
```

That account now gets in with its normal sign-in and its administrator role, without the second factor, for 30 minutes (at most 240). Everybody else still needs theirs. If the phone and the recovery codes are lost, remove the old authenticator, set up a new one under settings icon > Your sign-in, and end the access:

```sh
docker compose exec configuration node platform/server/cli-db.mjs mfa-reset '<subject>'
docker compose exec configuration node platform/server/cli-db.mjs break-glass-end '<subject>'
```

Opening, using and ending it are in the audit log. If the sign-in service itself fails, this does not help: with Keycloak use `identity/scripts/emergency-access.ps1` (its account signs in with a password and TOTP; sign in a second time if the first visit, which sets up the authenticator, is refused). With Auth0, recover the account in the Auth0 dashboard.

## 5. Checks outside the server

- "Production live check" runs daily once it is on `main`. Start it by hand under Actions > Production live check > Run workflow. It fails when `main` has server changes that are not deployed.
- It is not an uptime alert. For one, add an UptimeRobot HTTPS monitor every 5 minutes on `https://config.144-24-159-137.sslip.io/api/v1/ready`, expecting 200, with your e-mail as the alert contact.
- Auth0: Security > Multi-factor Auth shows whether the tenant asks administrators for a second factor.

## 6. Signed-in check on the live server

Note the date, the live commit and the result of each line in [PROJECT_STATUS.md](../PROJECT_STATUS.md).

| Who | Steps | Expected |
| --- | --- | --- |
| Owner (`config-admin`) | Open every page of the administrator dashboard; Monitoring > Health; Audit, open one entry | No error; backups "Up"; your sign-in is in the audit log |
| Owner | Add a test employee, onboard, suspend, activate, offboard, delete | Each step is confirmed and is in the audit log |
| Helpdesk (`config-helpdesk`) | Open Employees and Devices; look for Add employee, Approve and Audit | None of the three is offered |
| Employee (`employee`, with a record) | Portal: Apps, Install history, Devices, Security; then open `/admin/` | Pages load; `/admin/` says "No access" and names the account and the missing role |
