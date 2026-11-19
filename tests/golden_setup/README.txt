hiddenforge, your setup
=========================

Services:
  blog: BLOG_TOR_SERVICE_HOSTS="80:web:80"
Image:     sambent.dev/sam/hiddenforge:latest
Keys:      ./tor-keys

How to bring it up
------------------
1. Put your own compose.yml, with your backend service in it, in this folder next
   to compose.service.yml. hiddenforge does not write it; deploy.sh and the
   command in step 3 read it from here.
2. Make sure every backend service joins the `tor-internal` network and has no
   published ports.
3. ./deploy.sh   (or: docker compose -f compose.yml -f compose.service.yml up -d)

Where the addresses live
------------------------
  ./tor-keys/<service>/hostname   <- Tor's own hostname file
  ./tor-keys/<service>.onion      <- world-readable copy written at startup

Read one any time, from this folder:
  docker compose -f compose.yml -f compose.service.yml exec tor hiddenforge show --name <service>
or with the hiddenforge command (see "The hiddenforge command" below):
  hiddenforge show --keys ./tor-keys --name <service> --json

Services: blog

Back up the keys
----------------
BACK UP THE ENTIRE ./tor-keys DIRECTORY. A key IS a .onion address.
Losing it loses that address permanently.

Do not copy the folder: its service folders belong to the container's tor user
(uid 100), so your own account copies nothing from them. This command can read them
and writes one encrypted file (it asks for a passphrase):
  sudo hiddenforge backup --keys ./tor-keys --out ./keys-backup.tar.age
Keep that file, and the passphrase, somewhere other than this machine. To bring the
address back (after an uninstall, or on a new machine), put the folder back and restore:
  mkdir -p ./tor-keys
  hiddenforge restore --keys ./tor-keys --input ./keys-backup.tar.age
(If a container already used that folder, put sudo in front of the restore command.)

The hiddenforge command
-----------------------
The hiddenforge commands that run on this machine (backup, restore, show --keys) need
its command-line tool: one Python 3.10+ file with nothing else to install (backups also
need age or gpg). Install it where sudo also finds it:
  curl -O https://sambent.dev/sam/HiddenForge/raw/branch/master/scripts/hiddenforge
  sudo install -m 0755 hiddenforge /usr/local/bin/hiddenforge

If a backend is recreated on a different IP, hiddenforge notices and restarts
itself to follow it (this needs the restart policy the fragment sets).

Uninstall
---------
From this folder, stop and remove the containers (the key directory stays):
  docker compose -f compose.yml -f compose.service.yml down

WARNING: deleting the key directory deletes your .onion address(es) for ever.
Nothing can bring one back. Back up ./tor-keys first (see "Back up the keys" above) if
you may want it again.
The keys belong to the container's tor user (uid 100), so deleting them needs sudo:
  sudo rm -r ./tor-keys
