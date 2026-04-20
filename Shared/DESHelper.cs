using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Shared
{
    public static class DESHelper
    {
        // DES key must be exactly 8 bytes
        public static byte[] GenerateKey(string password)
        {
            // Derive 8-byte key from password using MD5 (simple demo)
            using var md5 = MD5.Create();
            var hash = md5.ComputeHash(Encoding.UTF8.GetBytes(password));
            var key = new byte[8];
            Array.Copy(hash, key, 8);
            // Fix DES parity bits
            for (int i = 0; i < 8; i++)
                key[i] = SetOddParity(key[i]);
            return key;
        }

        private static byte SetOddParity(byte b)
        {
            int count = 0;
            for (int i = 1; i < 8; i++)
                if ((b & (1 << i)) != 0) count++;
            if (count % 2 == 0) b |= 1;
            else b &= 0xFE;
            return b;
        }

        public static string Encrypt(string plainText, byte[] key)
        {
            using var des = DES.Create();
            des.Key = key;
            des.Mode = CipherMode.ECB;
            des.Padding = PaddingMode.PKCS7;
            using var ms = new MemoryStream();
            using var cs = new CryptoStream(ms, des.CreateEncryptor(), CryptoStreamMode.Write);
            var data = Encoding.UTF8.GetBytes(plainText);
            cs.Write(data, 0, data.Length);
            cs.FlushFinalBlock();
            return Convert.ToBase64String(ms.ToArray());
        }

        public static string Decrypt(string cipherText, byte[] key)
        {
            using var des = DES.Create();
            des.Key = key;
            des.Mode = CipherMode.ECB;
            des.Padding = PaddingMode.PKCS7;
            using var ms = new MemoryStream(Convert.FromBase64String(cipherText));
            using var cs = new CryptoStream(ms, des.CreateDecryptor(), CryptoStreamMode.Read);
            using var reader = new StreamReader(cs);
            return reader.ReadToEnd();
        }
    }
}
