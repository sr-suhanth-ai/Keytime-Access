
<img width="230" height="69" alt="image" src="https://github.com/user-attachments/assets/0e4e1a01-b70b-4d7f-b10e-424a7299d8b3" />


A lightweight, web-based Remote Desktop platform built with **Google AI Studio**.

Some of the fixes are fixed by Claude.

No extra third-party software or client installations are required—just this app and Windows' built-in **Microsoft Remote Desktop (RDP)** option enabled!

Features

* **Zero Extra Software:** Connects using only the native Microsoft RDP feature already built into Windows.
* **Built with Google AI Studio:** Designed for speed, simplicity, and an easy setup.
* **Fast Local Deployment:** Download, install, and run in seconds.

Prerequisites

Before connecting, make sure **Remote Desktop** is turned on for the target PC:
1. Open **Settings** on Windows.
2. Go to **System** > **Remote Desktop**.
3. Toggle **Enable Remote Desktop** to **On**.

Getting Started

Want to run or deploy this yourself? It's simple:

1. **Download** the project file from the Releases tab or Clone the repo using git and extract it.
2. **Any Doubt** If you have any doubt if being a virus you can check it in VirusTotal by the zip or the  
sha256:bd810203a642ddeebcd3e1efcc1845665dd986622effc9bd8fac152ea377cae0

3. Make sure you have NodeJS installed (If it's not installed use this URL to download it https://nodejs.org/en/download)
4. **Open a terminal** inside the extracted project folder.
5. **Install dependencies:**
   ```bash
   npm install
6. **Run it using PowerShell or any terminal:**
   ```bash
   $env:NODE_ENV="production"
   npx tsx server.ts
Unfortunately, this doesn't run on Cloudflare Workers because it needs a backend and you have to point your server IP to your domain's DNS.
