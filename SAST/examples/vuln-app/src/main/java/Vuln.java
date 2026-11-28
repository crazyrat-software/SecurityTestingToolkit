// Deliberately weak Java for the sastkit selftest. Do not copy.
import java.io.FileInputStream;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class Vuln {
    // hard-coded key and a fixed IV
    private static final byte[] KEY = "0123456789abcdef".getBytes();

    public byte[] encrypt(byte[] data) throws Exception {
        SecretKeySpec key = new SecretKeySpec(KEY, "AES");
        IvParameterSpec iv = new IvParameterSpec(new byte[16]);
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, key, iv);
        return c.doFinal(data);
    }

    public int firstByte(String path) {
        try {
            FileInputStream in = new FileInputStream(path);   // never closed
            return in.read();
        } catch (Exception e) {
        }
        return -1;
    }
}
