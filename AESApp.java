import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.Console;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Scanner;

public class AESApp {

    private static final String ALGORITHM = "AES/CBC/PKCS5Padding";
    private static final int KEY_SIZE = 256;
    private static final int ITERATIONS = 65536;
    private static final String PASSWORD_FILE = "password.dat";

    private static String sessionPassword = null;

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);

        try {
            authenticate(scanner);
        } catch (Exception e) {
            System.out.println("Authentication error: " + e.getMessage());
            return;
        }

        while (true) {
            System.out.println("\n==== AES Encryption App ====");
            System.out.println("1. Encrypt Text");
            System.out.println("2. Decrypt Text");
            System.out.println("3. Exit");
            System.out.print("Choose option: ");

            int choice;
            try {
                choice = Integer.parseInt(scanner.nextLine());
            } catch (Exception e) {
                System.out.println("Invalid input.");
                continue;
            }

            if (choice == 3) {
                System.out.println("Goodbye!");
                break;
            }

            try {
                if (choice == 1) {
                    System.out.print("Enter text to encrypt: ");
                    String plainText = scanner.nextLine();
                    String encrypted = encrypt(plainText, sessionPassword);
                    System.out.println("\nEncrypted:\n" + encrypted);

                } else if (choice == 2) {
                    System.out.print("Enter text to decrypt: ");
                    String encryptedText = scanner.nextLine();
                    String decrypted = decrypt(encryptedText, sessionPassword);
                    System.out.println("\nDecrypted:\n" + decrypted);

                } else {
                    System.out.println("Invalid option.");
                }

            } catch (Exception e) {
                System.out.println("Error: " + e.getMessage());
            }
        }

        scanner.close();
    }

    // 🔐 AUTH SYSTEM
    private static void authenticate(Scanner scanner) throws Exception {
        if (!Files.exists(Paths.get(PASSWORD_FILE))) {
            System.out.println("No password found. Create a new one.");
            String newPassword = promptPassword(scanner, true);

            savePasswordHash(newPassword);
            sessionPassword = newPassword;

            System.out.println("Password created successfully.");
        } else {
            System.out.println("Enter your password to unlock:");

            while (true) {
                String input = promptPassword(scanner, false);

                if (verifyPassword(input)) {
                    sessionPassword = input;
                    System.out.println("Access granted.");
                    break;
                } else {
                    System.out.println("Incorrect password. Try again.");
                }
            }
        }
    }

    private static String promptPassword(Scanner scanner, boolean confirm) {
        Console console = System.console();
        String password;

        if (console != null) {
            char[] pass = console.readPassword("Password: ");
            password = new String(pass);

            if (confirm) {
                char[] confirmPass = console.readPassword("Confirm Password: ");
                if (!Arrays.equals(pass, confirmPass)) {
                    System.out.println("Passwords do not match.");
                    return promptPassword(scanner, true);
                }
                Arrays.fill(confirmPass, ' ');
            }

            Arrays.fill(pass, ' ');

        } else {
            System.out.print("Password (visible): ");
            password = scanner.nextLine();

            if (confirm) {
                System.out.print("Confirm Password: ");
                String confirmPass = scanner.nextLine();
                if (!password.equals(confirmPass)) {
                    System.out.println("Passwords do not match.");
                    return promptPassword(scanner, true);
                }
            }
        }

        return password;
    }

    // 🔐 SAVE HASH
    private static void savePasswordHash(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] hash = md.digest(password.getBytes());
        Files.write(Paths.get(PASSWORD_FILE), hash);
    }

    // 🔐 VERIFY PASSWORD
    private static boolean verifyPassword(String input) throws Exception {
        byte[] stored = Files.readAllBytes(Paths.get(PASSWORD_FILE));

        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] inputHash = md.digest(input.getBytes());

        return Arrays.equals(stored, inputHash);
    }

    // 🔑 KEY GENERATION
    private static SecretKey getKeyFromPassword(String password, byte[] salt) throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, ITERATIONS, KEY_SIZE);
        SecretKey secret = factory.generateSecret(spec);
        return new SecretKeySpec(secret.getEncoded(), "AES");
    }

    // 🔒 ENCRYPT
    private static String encrypt(String input, String password) throws Exception {
        SecureRandom random = new SecureRandom();

        byte[] salt = new byte[16];
        random.nextBytes(salt);

        byte[] iv = new byte[16];
        random.nextBytes(iv);

        SecretKey key = getKeyFromPassword(password, salt);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));

        byte[] encrypted = cipher.doFinal(input.getBytes());

        byte[] combined = new byte[salt.length + iv.length + encrypted.length];
        System.arraycopy(salt, 0, combined, 0, salt.length);
        System.arraycopy(iv, 0, combined, salt.length, iv.length);
        System.arraycopy(encrypted, 0, combined, salt.length + iv.length, encrypted.length);

        return Base64.getEncoder().encodeToString(combined);
    }

    // 🔓 DECRYPT
    private static String decrypt(String input, String password) throws Exception {
        byte[] decoded = Base64.getDecoder().decode(input);

        byte[] salt = Arrays.copyOfRange(decoded, 0, 16);
        byte[] iv = Arrays.copyOfRange(decoded, 16, 32);
        byte[] ciphertext = Arrays.copyOfRange(decoded, 32, decoded.length);

        SecretKey key = getKeyFromPassword(password, salt);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(iv));

        byte[] decrypted = cipher.doFinal(ciphertext);
        return new String(decrypted);
    }
}