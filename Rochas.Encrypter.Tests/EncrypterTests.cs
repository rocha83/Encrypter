using System.Collections;
using System.Text;
using Rochas.Security.Encryption;

namespace Rochas.Encrypter.Tests;

public class EncrypterTests
{
    private const string CryptoKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="; // 32 bytes base64

    private static Security.Encryption.Encrypter CreateEncrypter()
    {
        return new Security.Encryption.Encrypter(CryptoKey);
    }

    #region Constructor

    [Fact]
    public void Constructor_EmptyKey_ThrowsArgumentNull()
    {
        Assert.Throws<ArgumentNullException>(() => new Security.Encryption.Encrypter(string.Empty));
    }

    [Fact]
    public void Constructor_WhitespaceKey_ThrowsArgumentNull()
    {
        Assert.Throws<ArgumentNullException>(() => new Security.Encryption.Encrypter("   "));
    }

    [Fact]
    public void Constructor_ValidKey_CreatesInstance()
    {
        var encrypter = new Security.Encryption.Encrypter(CryptoKey);
        Assert.NotNull(encrypter);
        encrypter.Dispose();
    }

    [Fact]
    public void Constructor_Default_CreatesInstance()
    {
        var encrypter = new Security.Encryption.Encrypter();
        Assert.NotNull(encrypter);
    }

    #endregion

    #region Text encryption

    [Fact]
    public void EncryptAsText_DecryptAsText_RoundTrips()
    {
        var encrypter = CreateEncrypter();
        var original = "texto secreto 123";

        var encrypted = encrypter.EncryptAsText(original);
        var decrypted = encrypter.DecryptAsText(encrypted);

        Assert.NotEqual(original, encrypted);
        Assert.Equal(original, decrypted);
    }

    [Fact]
    public void EncryptAsText_LongText_RoundTrips()
    {
        var encrypter = CreateEncrypter();
        var original = "texto de teste com tamanho maior para validar o ciframento";

        var decrypted = encrypter.DecryptAsText(encrypter.EncryptAsText(original));

        Assert.Equal(original, decrypted);
    }

    [Fact]
    public void EncryptAsText_SameInput_ProducesDifferentOutput()
    {
        var encrypter = CreateEncrypter();

        var encrypted1 = encrypter.EncryptAsText("mesmo texto");
        var encrypted2 = encrypter.EncryptAsText("mesmo texto");

        Assert.NotEqual(encrypted1, encrypted2);
    }

    [Fact]
    public void DecryptAsText_TamperedData_Throws()
    {
        var encrypter = CreateEncrypter();
        var encrypted = encrypter.EncryptAsText("dados");

        var tampered = encrypted.Remove(encrypted.Length - 2) + "AA";

        Assert.ThrowsAny<Exception>(() => encrypter.DecryptAsText(tampered));
    }

    #endregion

    #region Binary encryption

    [Fact]
    public void EncryptAsBinary_String_DecryptAsBinary_RoundTrips()
    {
        var encrypter = CreateEncrypter();
        var original = "conteúdo binário";

        var encrypted = encrypter.EncryptAsBinary(original);
        var decrypted = encrypter.DecryptAsBinary(encrypted);

        Assert.Equal(Encoding.UTF8.GetBytes(original), decrypted);
    }

    [Fact]
    public void EncryptAsBinary_ByteArray_RoundTrips()
    {
        var encrypter = CreateEncrypter();
        var source = Encoding.UTF8.GetBytes("dados em bytes");
        var sourceCopy = (byte[])source.Clone();

        var encrypted = encrypter.EncryptAsBinary(source);
        var decrypted = encrypter.DecryptAsBinary(encrypted);

        Assert.Equal(sourceCopy, decrypted);
    }

    [Fact]
    public void EncryptAsBinary_String_EncryptedText_Decrypts()
    {
        var encrypter = CreateEncrypter();
        var original = "texto";

        var encrypted = encrypter.EncryptAsText(original);
        var decrypted = encrypter.DecryptAsBinary(encrypted);

        Assert.Equal(Encoding.UTF8.GetBytes(original), decrypted);
    }

    [Fact]
    public void DecryptAsBinary_InvalidBase64_Throws()
    {
        var encrypter = CreateEncrypter();

        Assert.ThrowsAny<Exception>(() => encrypter.DecryptAsBinary("!não é base64!"));
    }

    #endregion

    #region BitArray encryption

    [Fact]
    public void EncryptBinary_DecryptBinary_RoundTrips()
    {
        var encrypter = CreateEncrypter();
        var bits = new BitArray(new[] { true, false, true, true, false, false, true, false });
        var arraySize = 8;

        var encrypted = encrypter.EncryptBinary(bits, arraySize);
        var decrypted = encrypter.DecryptBinary(encrypted, arraySize);

        Assert.Equal(arraySize, decrypted.Length);
        Assert.Equal(bits[0], decrypted[0]);
        Assert.Equal(bits[3], decrypted[3]);
        Assert.Equal(bits[6], decrypted[6]);
    }

    [Fact]
    public void EncryptAsString_BitArray_ReturnsBase64()
    {
        var encrypter = CreateEncrypter();
        var bits = new BitArray(new[] { true, true, false, false, true });

        var result = encrypter.EncryptAsString(bits, 5);

        Assert.False(string.IsNullOrEmpty(result));
    }

    [Fact]
    public void DecryptBinary_ReturnsText()
    {
        var encrypter = CreateEncrypter();
        var original = "abc";
        var encrypted = encrypter.EncryptAsText(original);
        var encryptedBytes = Convert.FromBase64String(encrypted);

        var result = encrypter.DecryptBinary(encryptedBytes);

        Assert.Equal(original, result);
    }

    #endregion

    #region Hashing

    [Fact]
    public void GenerateHash_ReturnsNonEmpty()
    {
        var encrypter = CreateEncrypter();

        var hash = encrypter.GenerateHash("dados");

        Assert.False(string.IsNullOrEmpty(hash));
    }

    [Fact]
    public void GenerateHash_SameInput_ReturnsSameHash()
    {
        var encrypter = CreateEncrypter();

        Assert.Equal(encrypter.GenerateHash("dados"), encrypter.GenerateHash("dados"));
    }

    [Fact]
    public void GenerateBase64Hash_ReturnsNonEmpty()
    {
        var encrypter = CreateEncrypter();

        Assert.False(string.IsNullOrEmpty(encrypter.GenerateBase64Hash("dados")));
    }

    [Fact]
    public void GenerateHexStringHash_ReturnsHex()
    {
        var encrypter = CreateEncrypter();

        var hash = encrypter.GenerateHexStringHash("dados");

        Assert.False(string.IsNullOrEmpty(hash));
    }

    [Fact]
    public void GenerateAuxHash_ReturnsNonEmpty()
    {
        var encrypter = CreateEncrypter();

        Assert.False(string.IsNullOrEmpty(encrypter.GenerateAuxHash("dados")));
    }

    [Fact]
    public void GenerateBase64AuxHash_ReturnsNonEmpty()
    {
        var encrypter = CreateEncrypter();

        Assert.False(string.IsNullOrEmpty(encrypter.GenerateBase64AuxHash("dados")));
    }

    [Fact]
    public void GenerateHexStringAuxHash_ReturnsHex()
    {
        var encrypter = CreateEncrypter();

        Assert.False(string.IsNullOrEmpty(encrypter.GenerateHexStringAuxHash("dados")));
    }

    #endregion

    #region Data generation

    [Fact]
    public void GeneratePassword_ReturnsEightChars()
    {
        var encrypter = CreateEncrypter();

        var password = encrypter.GeneratePassword();

        Assert.Equal(8, password.Length);
    }

    [Fact]
    public void GenerateVerifyDigits_ReturnsNonNegative()
    {
        var encrypter = CreateEncrypter();

        var digits = encrypter.GenerateVerifyDigits();

        Assert.InRange(digits, 0, 99998);
    }

    #endregion

    #region Missing key handling

    [Fact]
    public void EncryptAsText_WithoutKey_ThrowsArgumentNull()
    {
        var encrypter = new Security.Encryption.Encrypter();

        Assert.Throws<ArgumentNullException>(() => encrypter.EncryptAsText("texto"));
    }

    [Fact]
    public void DecryptAsText_WithoutKey_ThrowsArgumentNull()
    {
        var encrypter = new Security.Encryption.Encrypter();

        Assert.Throws<ArgumentNullException>(() => encrypter.DecryptAsText("AA=="));
    }

    [Fact]
    public void EncryptAsBinary_WithoutKey_ThrowsArgumentNull()
    {
        var encrypter = new Security.Encryption.Encrypter();

        Assert.Throws<ArgumentNullException>(() => encrypter.EncryptAsBinary("texto"));
    }

    [Fact]
    public void GenerateHash_WithoutKey_Works()
    {
        var encrypter = new Security.Encryption.Encrypter();

        Assert.False(string.IsNullOrEmpty(encrypter.GenerateHash("dados")));
    }

    #endregion
}
