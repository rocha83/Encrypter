# Rochas.Encrypter

[English](#english) | [Português](#português) | [Español](#español) | [Français](#français) | [Deutsch](#deutsch)

---

## English

**Rochas.Encrypter** is a cryptography and hashing utility for .NET (targeting `netstandard2.1`). It provides symmetric encryption based on the AES-GCM algorithm, SHA-512 hashing with several output formats, and helpers to generate passwords and verification digits.

### Features

- **AES-GCM symmetric encryption** of text, byte arrays and `BitArray` content, with a random nonce and authentication tag generated on every operation.
- **SHA-512 hashing** as a plain string, Base64 or hexadecimal output.
- **MD5 auxiliary hashing**, also available in Base64 and hexadecimal variants.
- **Password generation** and **verification-digit generation**.
- Fully compatible with .NET Standard 2.1.

### Requirements

Encryption and decryption methods require a cryptographic key informed as a **Base64 string**. When the key is null, empty or whitespace, or when an encryption method is called without a key, an `ArgumentNullException` is thrown.

Generate a 256-bit key like this:

```csharp
string cryptoKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
```

Store this key in a secure place (secret manager, environment variable, etc.). Data encrypted with one key cannot be decrypted with another key.

### Installation

Add the package to your project:

```bash
dotnet add package Rochas.Encrypter
```

### Quick Start

```csharp
using Rochas.Security.Encryption;
using System.Collections;
using System.Security.Cryptography;
using System.Text;

// Generate a 256-bit Base64 crypto key and store it securely
string cryptoKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

// Create the encrypter with the crypto key
using var encrypter = new Encrypter(cryptoKey);

// Encrypt and decrypt text
string encryptedText = encrypter.EncryptAsText("sensitive content");
string decryptedText = encrypter.DecryptAsText(encryptedText);

// Encrypt and decrypt byte arrays
byte[] encryptedBytes = encrypter.EncryptAsBinary(Encoding.UTF8.GetBytes("binary data"));
byte[] decryptedBytes = encrypter.DecryptAsBinary(encryptedBytes);

// Encrypt and decrypt BitArray content
var bits = new BitArray(new[] { true, false, true, false });
byte[] encryptedBits = encrypter.EncryptBinary(bits, 4);
BitArray decryptedBits = encrypter.DecryptBinary(encryptedBits, 4);

// BitArray to Base64 string and back
string encryptedBitString = encrypter.EncryptAsString(bits, 4);

// SHA-512 hashes (do not require a crypto key)
string hash = encrypter.GenerateHash("data");
string base64Hash = encrypter.GenerateBase64Hash("data");
string hexHash = encrypter.GenerateHexStringHash("data");

// MD5 auxiliary hashes
string auxHash = encrypter.GenerateAuxHash("data");
string auxBase64Hash = encrypter.GenerateBase64AuxHash("data");
string auxHexHash = encrypter.GenerateHexStringAuxHash("data");

// Generate a password (8 characters) and verification digits (0 to 99998)
string password = encrypter.GeneratePassword();
int verifyDigits = encrypter.GenerateVerifyDigits();
```

For hashing only, you can also use the parameterless constructor:

```csharp
using var encrypter = new Encrypter();
string hash = encrypter.GenerateHexStringHash("data");
```

### License

Distributed under the GNU GPL v2 license. See [LICENSE](LICENSE).

---

## Português

**Rochas.Encrypter** é um utilitário de criptografia e hash para .NET (direcionado a `netstandard2.1`). Ele fornece criptografia simétrica baseada no algoritmo AES-GCM, hash SHA-512 em vários formatos de saída e geradores de senha e dígitos verificadores.

### Recursos

- **Criptografia simétrica AES-GCM** de texto, matrizes de bytes e conteúdo `BitArray`, com nonce aleatório e tag de autenticação gerados em cada operação.
- **Hash SHA-512** como string simples, Base64 ou hexadecimal.
- **Hash auxiliar MD5**, também disponível nas variantes Base64 e hexadecimal.
- **Geração de senha** e **geração de dígitos verificadores**.
- Totalmente compatível com .NET Standard 2.1.

### Requisitos

Os métodos de criptografia e descriptografia exigem uma chave criptográfica informada como **string Base64**. Quando a chave é nula, vazia ou contém apenas espaços, ou quando um método de criptografia é chamado sem chave, uma `ArgumentNullException` é lançada.

Gere uma chave de 256 bits assim:

```csharp
string cryptoKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
```

Armazene essa chave em um local seguro (secret manager, variável de ambiente etc.). Dados criptografados com uma chave não podem ser descriptografados com outra chave.

### Instalação

Adicione o pacote ao seu projeto:

```bash
dotnet add package Rochas.Encrypter
```

### Exemplo Rápido

```csharp
using Rochas.Security.Encryption;
using System.Collections;
using System.Security.Cryptography;
using System.Text;

// Generate a 256-bit Base64 crypto key and store it securely
string cryptoKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

// Create the encrypter with the crypto key
using var encrypter = new Encrypter(cryptoKey);

// Encrypt and decrypt text
string encryptedText = encrypter.EncryptAsText("sensitive content");
string decryptedText = encrypter.DecryptAsText(encryptedText);

// Encrypt and decrypt byte arrays
byte[] encryptedBytes = encrypter.EncryptAsBinary(Encoding.UTF8.GetBytes("binary data"));
byte[] decryptedBytes = encrypter.DecryptAsBinary(encryptedBytes);

// Encrypt and decrypt BitArray content
var bits = new BitArray(new[] { true, false, true, false });
byte[] encryptedBits = encrypter.EncryptBinary(bits, 4);
BitArray decryptedBits = encrypter.DecryptBinary(encryptedBits, 4);

// BitArray to Base64 string and back
string encryptedBitString = encrypter.EncryptAsString(bits, 4);

// SHA-512 hashes (do not require a crypto key)
string hash = encrypter.GenerateHash("data");
string base64Hash = encrypter.GenerateBase64Hash("data");
string hexHash = encrypter.GenerateHexStringHash("data");

// MD5 auxiliary hashes
string auxHash = encrypter.GenerateAuxHash("data");
string auxBase64Hash = encrypter.GenerateBase64AuxHash("data");
string auxHexHash = encrypter.GenerateHexStringAuxHash("data");

// Generate a password (8 characters) and verification digits (0 to 99998)
string password = encrypter.GeneratePassword();
int verifyDigits = encrypter.GenerateVerifyDigits();
```

Para usar apenas hashing, você também pode usar o construtor sem parâmetros:

```csharp
using var encrypter = new Encrypter();
string hash = encrypter.GenerateHexStringHash("data");
```

### Licença

Distribuído sob a licença GNU GPL v2. Consulte [LICENSE](LICENSE).

---

## Español

**Rochas.Encrypter** es una utilidad de criptografía y hash para .NET (orientada a `netstandard2.1`). Proporciona cifrado simétrico basado en el algoritmo AES-GCM, hash SHA-512 en varios formatos de salida y generación de contraseñas y dígitos verificadores.

### Características

- **Cifrado simétrico AES-GCM** de texto, matrices de bytes y contenido `BitArray`, con nonce aleatorio y etiqueta de autenticación generados en cada operación.
- **Hash SHA-512** como cadena simple, Base64 o hexadecimal.
- **Hash auxiliar MD5**, también disponible en las variantes Base64 y hexadecimal.
- **Generación de contraseñas** y **generación de dígitos verificadores**.
- Totalmente compatible con .NET Standard 2.1.

### Requisitos

Los métodos de cifrado y descifrado requieren una clave criptográfica informada como **cadena Base64**. Cuando la clave es nula, vacía o contiene solo espacios, o cuando se llama a un método de cifrado sin clave, se lanza una `ArgumentNullException`.

Genere una clave de 256 bits de esta manera:

```csharp
string cryptoKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
```

Guarde esta clave en un lugar seguro (administrador de secretos, variable de entorno, etc.). Los datos cifrados con una clave no se pueden descifrar con otra clave.

### Instalación

Agregue el paquete a su proyecto:

```bash
dotnet add package Rochas.Encrypter
```

### Inicio Rápido

```csharp
using Rochas.Security.Encryption;
using System.Collections;
using System.Security.Cryptography;
using System.Text;

// Generate a 256-bit Base64 crypto key and store it securely
string cryptoKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

// Create the encrypter with the crypto key
using var encrypter = new Encrypter(cryptoKey);

// Encrypt and decrypt text
string encryptedText = encrypter.EncryptAsText("sensitive content");
string decryptedText = encrypter.DecryptAsText(encryptedText);

// Encrypt and decrypt byte arrays
byte[] encryptedBytes = encrypter.EncryptAsBinary(Encoding.UTF8.GetBytes("binary data"));
byte[] decryptedBytes = encrypter.DecryptAsBinary(encryptedBytes);

// Encrypt and decrypt BitArray content
var bits = new BitArray(new[] { true, false, true, false });
byte[] encryptedBits = encrypter.EncryptBinary(bits, 4);
BitArray decryptedBits = encrypter.DecryptBinary(encryptedBits, 4);

// BitArray to Base64 string and back
string encryptedBitString = encrypter.EncryptAsString(bits, 4);

// SHA-512 hashes (do not require a crypto key)
string hash = encrypter.GenerateHash("data");
string base64Hash = encrypter.GenerateBase64Hash("data");
string hexHash = encrypter.GenerateHexStringHash("data");

// MD5 auxiliary hashes
string auxHash = encrypter.GenerateAuxHash("data");
string auxBase64Hash = encrypter.GenerateBase64AuxHash("data");
string auxHexHash = encrypter.GenerateHexStringAuxHash("data");

// Generate a password (8 characters) and verification digits (0 to 99998)
string password = encrypter.GeneratePassword();
int verifyDigits = encrypter.GenerateVerifyDigits();
```

Para solo hash, también puede usar el constructor sin parámetros:

```csharp
using var encrypter = new Encrypter();
string hash = encrypter.GenerateHexStringHash("data");
```

### Licencia

Distribuido bajo la licença GNU GPL v2. Consulte [LICENSE](LICENSE).

---

## Français

**Rochas.Encrypter** est un utilitaire de cryptographie et de hachage pour .NET (ciblant `netstandard2.1`). Il fournit un chiffrement symétrique basé sur l'algorithme AES-GCM, le hachage SHA-512 dans plusieurs formats de sortie, ainsi que la génération de mots de passe et de chiffres de vérification.

### Fonctionnalités

- **Chiffrement symétrique AES-GCM** de texte, de tableaux d'octets et de contenu `BitArray`, avec un nonce aléatoire et un tag d'authentification générés à chaque opération.
- **Hachage SHA-512** sous forme de chaîne simple, Base64 ou hexadécimale.
- **Hachage auxiliaire MD5**, également disponible dans les variantes Base64 et hexadécimale.
- **Génération de mots de passe** et **génération de chiffres de vérification**.
- Entièrement compatible avec .NET Standard 2.1.

### Exigences

Les méthodes de chiffrement et de déchiffrement nécessitent une clé cryptographique fournie sous forme de **chaîne Base64**. Lorsque la clé est nulle, vide ou ne contient que des espaces, ou lorsqu'une méthode de chiffrement est appelée sans clé, une `ArgumentNullException` est levée.

Générez une clé de 256 bits comme suit :

```csharp
string cryptoKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
```

Stockez cette clé dans un endroit sûr (gestionnaire de secrets, variable d'environnement, etc.). Les données chiffrées avec une clé ne peuvent pas être déchiffrées avec une autre clé.

### Installation

Ajoutez le package à votre projet :

```bash
dotnet add package Rochas.Encrypter
```

### Démarrage Rapide

```csharp
using Rochas.Security.Encryption;
using System.Collections;
using System.Security.Cryptography;
using System.Text;

// Generate a 256-bit Base64 crypto key and store it securely
string cryptoKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

// Create the encrypter with the crypto key
using var encrypter = new Encrypter(cryptoKey);

// Encrypt and decrypt text
string encryptedText = encrypter.EncryptAsText("sensitive content");
string decryptedText = encrypter.DecryptAsText(encryptedText);

// Encrypt and decrypt byte arrays
byte[] encryptedBytes = encrypter.EncryptAsBinary(Encoding.UTF8.GetBytes("binary data"));
byte[] decryptedBytes = encrypter.DecryptAsBinary(encryptedBytes);

// Encrypt and decrypt BitArray content
var bits = new BitArray(new[] { true, false, true, false });
byte[] encryptedBits = encrypter.EncryptBinary(bits, 4);
BitArray decryptedBits = encrypter.DecryptBinary(encryptedBits, 4);

// BitArray to Base64 string and back
string encryptedBitString = encrypter.EncryptAsString(bits, 4);

// SHA-512 hashes (do not require a crypto key)
string hash = encrypter.GenerateHash("data");
string base64Hash = encrypter.GenerateBase64Hash("data");
string hexHash = encrypter.GenerateHexStringHash("data");

// MD5 auxiliary hashes
string auxHash = encrypter.GenerateAuxHash("data");
string auxBase64Hash = encrypter.GenerateBase64AuxHash("data");
string auxHexHash = encrypter.GenerateHexStringAuxHash("data");

// Generate a password (8 characters) and verification digits (0 to 99998)
string password = encrypter.GeneratePassword();
int verifyDigits = encrypter.GenerateVerifyDigits();
```

Pour le hachage uniquement, vous pouvez également utiliser le constructeur sans paramètre :

```csharp
using var encrypter = new Encrypter();
string hash = encrypter.GenerateHexStringHash("data");
```

### Licence

Distribué sous la licence GNU GPL v2. Voir [LICENSE](LICENSE).

---

## Deutsch

**Rochas.Encrypter** ist ein Kryptografie- und Hashing-Werkzeug für .NET (zielt auf `netstandard2.1`). Es bietet symmetrische Verschlüsselung auf Basis des AES-GCM-Algorithmus, SHA-512-Hashing in mehreren Ausgabeformaten sowie die Erzeugung von Passwörtern und Prüfziffern.

### Funktionen

- **Symmetrische AES-GCM-Verschlüsselung** von Text, Byte-Arrays und `BitArray`-Inhalten, mit einer bei jeder Operation erzeugten zufälligen Nonce und einem Authentifizierungs-Tag.
- **SHA-512-Hashing** als einfache Zeichenfolge, Base64 oder hexadezimal.
- **Zusätzliches MD5-Hashing**, ebenfalls in Base64- und Hexadezimal-Varianten verfügbar.
- **Passwortgenerierung** und **Prüfzifferngenerierung**.
- Vollständig kompatibel mit .NET Standard 2.1.

### Voraussetzungen

Die Ver- und Entschlüsselungsmethoden erfordern einen kryptografischen Schlüssel, der als **Base64-Zeichenfolge** angegeben wird. Wenn der Schlüssel null, leer oder nur aus Leerzeichen besteht oder wenn eine Verschlüsselungsmethode ohne Schlüssel aufgerufen wird, wird eine `ArgumentNullException` ausgelöst.

Erzeugen Sie einen 256-Bit-Schlüssel wie folgt:

```csharp
string cryptoKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
```

Bewahren Sie diesen Schlüssel an einem sicheren Ort auf (Secret Manager, Umgebungsvariable usw.). Mit einem Schlüssel verschlüsselte Daten können nicht mit einem anderen Schlüssel entschlüsselt werden.

### Installation

Fügen Sie das Paket zu Ihrem Projekt hinzu:

```bash
dotnet add package Rochas.Encrypter
```

### Schnellstart

```csharp
using Rochas.Security.Encryption;
using System.Collections;
using System.Security.Cryptography;
using System.Text;

// Generate a 256-bit Base64 crypto key and store it securely
string cryptoKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

// Create the encrypter with the crypto key
using var encrypter = new Encrypter(cryptoKey);

// Encrypt and decrypt text
string encryptedText = encrypter.EncryptAsText("sensitive content");
string decryptedText = encrypter.DecryptAsText(encryptedText);

// Encrypt and decrypt byte arrays
byte[] encryptedBytes = encrypter.EncryptAsBinary(Encoding.UTF8.GetBytes("binary data"));
byte[] decryptedBytes = encrypter.DecryptAsBinary(encryptedBytes);

// Encrypt and decrypt BitArray content
var bits = new BitArray(new[] { true, false, true, false });
byte[] encryptedBits = encrypter.EncryptBinary(bits, 4);
BitArray decryptedBits = encrypter.DecryptBinary(encryptedBits, 4);

// BitArray to Base64 string and back
string encryptedBitString = encrypter.EncryptAsString(bits, 4);

// SHA-512 hashes (do not require a crypto key)
string hash = encrypter.GenerateHash("data");
string base64Hash = encrypter.GenerateBase64Hash("data");
string hexHash = encrypter.GenerateHexStringHash("data");

// MD5 auxiliary hashes
string auxHash = encrypter.GenerateAuxHash("data");
string auxBase64Hash = encrypter.GenerateBase64AuxHash("data");
string auxHexHash = encrypter.GenerateHexStringAuxHash("data");

// Generate a password (8 characters) and verification digits (0 to 99998)
string password = encrypter.GeneratePassword();
int verifyDigits = encrypter.GenerateVerifyDigits();
```

Für reines Hashing können Sie auch den parameterlosen Konstruktor verwenden:

```csharp
using var encrypter = new Encrypter();
string hash = encrypter.GenerateHexStringHash("data");
```

### Lizenz

Verteilt unter der GNU-GPL-v2-Lizenz. Siehe [LICENSE](LICENSE).
