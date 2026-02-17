using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

class Lab1_Crypto
{
    static void Main()
    {
        // Параметры варианта
        int SEED = 4112;
        int LEN = 21;
        int K = 7;
        string PREFIX = "HELLO_1"; // 7 символов

        Console.WriteLine("=== Лабораторная работа №1: Повторное использование гаммы ===");
        Console.WriteLine($"Параметры: SEED={SEED}, LEN={LEN}, K={K}, PREFIX='{PREFIX}'\n");

        // ===== Часть 1: Подготовка сообщений =====
        byte[] P1 = Encoding.ASCII.GetBytes(PREFIX).Concat(
            Encoding.ASCII.GetBytes(" SECRET_MSG_1")
        ).Take(LEN).ToArray();

        byte[] P2 = Encoding.ASCII.GetBytes("Payment: $1000 to Bob").Take(LEN).ToArray();

        Console.WriteLine("P1 (исходное): " + Encoding.ASCII.GetString(P1));
        Console.WriteLine("P2 (исходное): " + Encoding.ASCII.GetString(P2) + "\n");

        // ===== Часть 2: Генерация гаммы и шифрование =====
        byte[] G = GenerateGamma(SEED, LEN);
        byte[] C1 = XorBytes(P1, G);
        byte[] C2 = XorBytes(P2, G);

        PrintHex("P1 (первые 16 байт)", P1.Take(16).ToArray());
        PrintHex("P2 (первые 16 байт)", P2.Take(16).ToArray());
        PrintHex("G  (первые 16 байт)", G.Take(16).ToArray());
        PrintHex("C1 (первые 16 байт)", C1.Take(16).ToArray());
        PrintHex("C2 (первые 16 байт)", C2.Take(16).ToArray());
        Console.WriteLine();

        // ===== Часть 3: Атака known-plaintext =====
        byte[] X = XorBytes(C1, C2);
        byte[] prefixBytes = Encoding.ASCII.GetBytes(PREFIX).Take(K).ToArray();
        byte[] recoveredP2Prefix = XorBytes(X.Take(K).ToArray(), prefixBytes);

        Console.WriteLine("=== Атака known-plaintext ===");
        Console.WriteLine($"Известный префикс P1: '{PREFIX}'");
        Console.WriteLine($"Восстановленный префикс P2: '{Encoding.ASCII.GetString(recoveredP2Prefix)}'");
        Console.WriteLine($"Оригинальный префикс P2:    '{Encoding.ASCII.GetString(P2.Take(K).ToArray())}'");
        Console.WriteLine($"Совпадение: {Encoding.ASCII.GetString(recoveredP2Prefix) == Encoding.ASCII.GetString(P2.Take(K).ToArray())}\n");

        // ===== Часть 4: Исправление ошибки =====
        byte[] G2 = GenerateGamma(SEED + 1, LEN);
        byte[] C2_fixed = XorBytes(P2, G2);
        byte[] X_fixed = XorBytes(C1, C2_fixed);
        byte[] recoveredP2Prefix_fixed = XorBytes(X_fixed.Take(K).ToArray(), prefixBytes);

        Console.WriteLine("=== Контрастный эксперимент (уникальная гамма) ===");
        Console.WriteLine($"Восстановленный префикс P2 с разными гаммами: '{Encoding.ASCII.GetString(recoveredP2Prefix_fixed)}'");
        Console.WriteLine("Результат нечитаемый → атака не удалась (как и ожидалось)");
    }

    // Генерация гаммы через учебный PRNG (Random с фиксированным seed)
    static byte[] GenerateGamma(int seed, int length)
    {
        var random = new Random(seed);
        byte[] gamma = new byte[length];
        random.NextBytes(gamma);
        return gamma;
    }

    // Побайтовый XOR
    static byte[] XorBytes(byte[] a, byte[] b)
    {
        byte[] result = new byte[a.Length];
        for (int i = 0; i < a.Length; i++)
            result[i] = (byte)(a[i] ^ b[i]);
        return result;
    }

    // Вывод в шестнадцатеричном формате
    static void PrintHex(string label, byte[] data)
    {
        Console.WriteLine($"{label}: {BitConverter.ToString(data).Replace("-", " ")}");
    }
}