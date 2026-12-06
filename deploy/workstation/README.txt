ARGUS Workstation for Linux (x86-64)
====================================

One examiner, this machine only. The API, the analysis runner and the console listen on 127.0.0.1.

Requirements: Linux x86-64 with glibc 2.28 or newer, and Python 3.11, 3.12 or 3.13 on PATH (as python3.X).

  1. Check the download:      sha256sum -c argus-workstation-*.tar.gz.sha256
  2. Unpack it anywhere:      tar -xzf argus-workstation-*.tar.gz
  3. Initialise once:         ./argus-workstation-*/bin/argus-workstation init
  4. Start:                   ./argus-workstation-*/bin/argus-workstation start
  5. Stop:                    ./argus-workstation-*/bin/argus-workstation stop

`init` prints where the generated passwords are stored (files only you can read). Sign in as `admin` to install your licence;
without a licence ARGUS opens read-only. Do case work as `examiner`.

Third-party analysis tools (The Sleuth Kit, capa, FLOSS, ExifTool, qpdf) are not included. The System page shows which tools are
available on this machine; analyses that need a missing tool report it as unavailable, never as a clean result.

Your data stays in ~/.local/share/argus-workstation (or $ARGUS_WORKSTATION_HOME). Nothing is sent anywhere.
Back it up while ARGUS is stopped.
