<div align="center">

# VaultIQ

### Secure Password Manager

A secure password management application built with **Python**, **Flask**, **SQLite**, **bcrypt**, and **Fernet Encryption**.

Developed as part of the **Samsung Innovation Campus (SIC) Internship Program**.

</div>

---

## Overview

VaultIQ is a secure password management application designed to help users safely store, organize, and manage their digital credentials. The application combines secure authentication, encrypted password storage, and an intuitive user interface to provide a reliable solution for password management.

The project implements modern cybersecurity practices by utilizing bcrypt for password hashing, Fernet encryption for credential protection, and SQLite for secure local data storage.

---

## Features

- Secure user registration and login
- bcrypt password hashing
- Fernet encryption for stored passwords
- Add, view, search, edit, and delete credentials
- Password generator
- Password strength analysis
- Activity logging
- Secure SQLite database integration
- Modern web interface using Flask

---

## Technology Stack

| Category | Technology |
|----------|------------|
| Programming Language | Python |
| Backend | Flask |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Authentication | bcrypt |
| Encryption | Fernet (Cryptography) |
| Version Control | Git & GitHub |

---

## Installation

### Clone the repository

```bash
git clone https://github.com/aliciaa-20/vaultiq-password-manager.git
```

### Navigate to the project directory

```bash
cd vaultiq-password-manager
```

### Create a virtual environment

```bash
python -m venv venv
```

### Activate the virtual environment

**Windows**

```bash
venv\Scripts\activate
```

**macOS / Linux**

```bash
source venv/bin/activate
```

### Install dependencies

```bash
pip install -r requirements.txt
```

### Run the application

```bash
python app.py
```

Open your browser and visit:

```
http://127.0.0.1:5000
```

---

## Application Features

### User Authentication

- User Registration
- Secure Login
- bcrypt Password Hashing

### Credential Management

- Add Credentials
- View Credentials
- Search Credentials
- Edit Credentials
- Delete Credentials

### Security

- Encrypted Password Storage
- Secure Authentication
- Fernet Encryption
- SQLite Database

### Password Utilities

- Strong Password Generator
- Password Strength Analysis

---

## Learning Outcomes

Through the development of VaultIQ, the following concepts and skills were gained:

- Secure user authentication using bcrypt password hashing
- Password encryption and decryption using the Fernet algorithm
- CRUD operations using SQLite databases
- Backend web development with Flask
- Frontend development using HTML, CSS, and JavaScript
- Database design and management
- Secure software development practices
- Version control using Git and GitHub
- Building and deploying a full stack web application
- Practical application of cybersecurity principles

---

## Future Enhancements

- Two Factor Authentication (2FA)
- Cloud Backup and Synchronization
- Browser Extension
- Password Breach Detection
- Password Reuse Detection
- Secure Backup and Restore
- Dark Mode
- Mobile Application Support

---

## Contributors

- **Alicia Theresa Pereira**
- **Chanchal Vora**

---

## Repository

GitHub Repository:

**https://github.com/aliciaa-20/vaultiq-password-manager**

---

## License

This project was developed as part of the **Samsung Innovation Campus (SIC) Internship Program** and is licensed under the **MIT License**.

## Windows Hello / Fingerprint Login

VaultIQ supports platform passkeys through WebAuthn. On Windows, a supported Windows Hello fingerprint sensor can be used as the second verification step.

### Local setup

1. Configure Windows Hello fingerprint in Windows Settings > Accounts > Sign-in options.
2. Start VaultIQ with `python app.py`.
3. Open **http://localhost:5000** in Chrome or Edge. Use `localhost`, not `127.0.0.1`, because the WebAuthn origin is configured as `http://localhost:5000` by default.
4. Sign in with your username and master password.
5. Open **Security Center**.
6. Under **Fingerprint / Passkey**, select **Register this device**.
7. Approve the Windows Hello prompt and complete fingerprint verification.
8. Log out and sign in again. On the second verification screen, select **Use Windows Hello**.

The biometric template stays with Windows Hello. VaultIQ stores only the WebAuthn credential ID, public key and signature counter needed to verify the cryptographic authentication response.

If a deployment uses another hostname, set `VAULTIQ_RP_ID` and `VAULTIQ_ORIGIN` to matching values before starting Flask.


## Windows Hello
VaultIQ uses WebAuthn platform authentication. Use http://localhost:5000 for local development so the configured RP ID and origin match. Windows Hello handles the biometric/PIN verification; VaultIQ stores only the WebAuthn public credential information.
