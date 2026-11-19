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
  hiddenforge show --keys ./tor-keys --name <service> --json

Services: blog

BACK UP THE ENTIRE ./tor-keys DIRECTORY. A key IS a .onion address.
Losing it loses that address permanently.

If a backend is recreated on a different IP, hiddenforge notices and restarts
itself to follow it (this needs the restart policy the fragment sets).

Uninstall
---------
From this folder, stop and remove the containers (the key directory stays):
  docker compose -f compose.yml -f compose.service.yml down

WARNING: deleting the key directory deletes your .onion address(es) for ever.
Nothing can bring one back. Back up ./tor-keys first if you may want it again.
The keys belong to the container's tor user (uid 100), so deleting them needs sudo:
  sudo rm -r ./tor-keys
