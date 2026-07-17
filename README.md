## **SOCipher :closed_lock_with_key:** 

<p align="center">
  <strong>A lightweight, cross-platform encryption library for Delphi.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Delphi-12%2B-red.svg">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Android-blue.svg">
  <img src="https://img.shields.io/badge/License-MIT%202.0-green.svg">
</p>

## Overview

A simple, cross-platform Delphi/FireMonkey library for encrypting and decrypting sensitive data (passwords, tokens, configuration secrets, etc.) using each operating system's native, OS-managed key storage — no custom key management required.


## Installation

### Using BOSS

The recommended installation method is using the **BOSS** package manager.

```bash
boss install github.com/maiconpires/SOCipher
```

### Manual Installation

Clone the repository:

```bash
git clone https://github.com/maiconpires/SOCipher.git
```

Add the library folder to your Delphi Library Path or project Search Path.

## Basic Usage

### Uses clause
```pascal
uses
  SOCipher;
```

### Usage examples

All examples below use TSOCipher, the platform-agnostic alias — the same code compiles and runs correctly on both Windows and Android.

### Encrypt / decrypt a string to raw bytes
```pascal
uses
  SOCipher;

var
  Encrypted: TBytes;
  PlainText, Decrypted: string;
begin
  PlainText := 'my-super-secret-db-password';

  // Encrypt (the '123' argument is the optional entropy/extra secret)
  Encrypted := TSOCipher.Encrypt(PlainText, '123', False);

  // Decrypt back (same entropy must be used, or it will fail)
  Decrypted := TSOCipher.Decrypt(Encrypted, '123', False);
end;
```

### Encrypt / decrypt to/from a Base64 string

Useful when you need to store the result somewhere text-based, like an .ini, .json, or a database column.

```pascal
uses
  SOCipher;

var
  Base64Cipher: string;
  Decrypted: string;
begin
  Base64Cipher := TSOCipher.EncryptToBase64('my-api-token', '123', False);
  // -> store Base64Cipher wherever you like

  Decrypted := TSOCipher.DecryptFromBase64(Base64Cipher, '123', False);
end;
```

### Save and load an encrypted value directly to/from a file
```pascal
uses
  SOCipher, System.IOUtils;

var
  FileName: string;
  Loaded: string;
begin
  FileName := TPath.Combine(TPath.GetDocumentsPath, 'config.txt');

  // Encrypts 'edtText.Text' and writes the Base64 result to the file
  TSOCipher.SaveEncryptedToFile(FileName, 'my-secret-value', '123', False);

  // Reads the file back and decrypts it
  Loaded := TSOCipher.LoadEncryptedFromFile(FileName, '123', False);
end;
```

### Handling errors

Both platform implementations raise ESOCipherException (aliased from the platform-specific exception) when encryption or decryption fails — for example, if the wrong entropy is supplied or the data was tampered with:
```pascal
uses
  SOCipher;

begin
  try
    ShowMessage(TSOCipher.DecryptFromBase64(StoredValue, 'wrong-entropy', False));
  except
    on E: ESOCipherException do
      ShowMessage('Could not decrypt the value: ' + E.Message);
  end;
end;
```

## Sample project

A complete, minimal FireMonkey application demonstrating every method above (Encrypt / Decrypt / EncryptToBase64 / DecryptFromBase64 / SaveEncryptedToFile / LoadEncryptedFromFile) is available at _**samples/simple**_, _targeting both Windows and Android_.

## Features

- **Data encrypted on one machine/user (Windows) or one app install (Android) generally cannot be decrypted elsewhere.** Since the key is bound to the OS/user/device, moving the encrypted blob to another machine, reinstalling the app, or clearing app data on Android will make previously encrypted values unrecoverable by design. Plan your key-rotation / re-provisioning strategy accordingly.
- **Entropy is not a password-based key derivation.** It's an additional authentication/binding factor on top of the OS-managed key — it does not replace the OS key, and a weak or empty entropy value does not, by itself, weaken the underlying AES/DPAPI key strength.
- **No implementation yet for macOS, iOS, or Linux.** Compiling SOCipher for those targets triggers an intentional compile-time error, so you know immediately that platform support is missing rather than getting a silent runtime failure.

## Supported Platforms

| Platform | Status |
|----------|:------:|
| Android | ✅ |
| iOS |  |
| Linux |   |
| macOS |   |
| Windows | ✅ |

Platform-specific implementations may use different cryptographic providers while exposing the same public API.


# Requirements

- Delphi 12 Athens or newer
- BOSS Package Manager (recommended)

---

# License

SOCipher is licensed under the MIT License.

See the LICENSE file for details.

---

# Author

**Maicon Pires**

Delphi Developer • Software Architect • Technical Instructor

GitHub:
https://github.com/maiconpires
# Support

If this project helps you, consider giving it a ⭐ on GitHub.
