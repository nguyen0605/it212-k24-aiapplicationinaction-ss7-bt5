# BÀI 5: Sáng tạo (Thiết kế Cổng Giải mã Cấu hình Bảo mật)

## 1. Mô tả ngắn gọn ý đồ thiết kế quy trình giải mã và kiểm thử lỗi
Quy trình được thiết kế nhằm xây dựng một module giải mã mật khẩu bảo mật (Security Decryptor) chuẩn doanh nghiệp:
* **Tính bảo mật cao:** Sử dụng thư viện giải mã AES tiêu chuẩn của Java (`javax.crypto`) chạy trên môi trường Java 17.
* **Xử lý kịch bản lỗi biên "What-if" an toàn:** Để tránh rò rỉ các lỗ hổng bảo mật (như lỗ hổng Oracle Padding) hoặc làm lộ thông tin nhạy cảm của mật khẩu gốc/khóa gốc qua log hệ thống, các lỗi cụ thể như `BadPaddingException` (sai khóa), `InvalidKeyException` (khóa hỏng) sẽ được bẫy lại. Hệ thống sẽ che giấu chi tiết kỹ thuật bằng cách ném ra một ngoại lệ tùy chỉnh có tên là `DecryptionException` với thông điệp chung chung và thực hiện log an toàn (chỉ log trạng thái lỗi, không in thông tin mật khẩu hay khóa).
* **Kiểm thử logic toàn diện:** Viết các ca kiểm thử JUnit 5 bao phủ cả trường hợp giải mã thành công lẫn các trường hợp kích hoạt lỗi biên (null, sai khóa, định dạng hỏng).

---

## 2. Nội dung Prompt gửi AI (chứa kịch bản What-if)

```text
Hãy đóng vai trò là một chuyên gia Bảo mật phần mềm Java (Application Security Engineer). Tôi cần bạn viết một class Java có tên là SecurityDecryptor để giải mã chuỗi mật khẩu cơ sở dữ liệu đã mã hóa bằng thuật toán AES.

[Yêu cầu kỹ thuật]
1. Viết phương thức public String decrypt(String encryptedPassword, String secretKey) throws DecryptionException sử dụng thuật toán AES. Ràng buộc: Java 17, sử dụng thư viện tiêu chuẩn javax.crypto.
2. (Kịch bản bẫy lỗi What-if): Hãy xử lý các trường hợp nếu mật khẩu hỏng, key bị null, sai khóa giải mã, hoặc chuỗi đầu vào rỗng. Bẫy các ngoại lệ của Java như BadPaddingException, InvalidKeyException, ném ra ngoại lệ tùy chỉnh DecryptionException với thông điệp an toàn. 
   - RÀNG BUỘC BẢO MẬT: Tuyệt đối không ghi log hay in ra màn hình nội dung của secretKey hoặc encryptedPassword khi xảy ra lỗi để tránh rò rỉ dữ liệu nhạy cảm.
3. Viết class JUnit 5 Test đi kèm để kiểm thử kịch bản giải mã thành công và kịch bản lỗi do truyền sai khóa giải mã (đảm bảo DecryptionException được ném ra).
```

---

## 3. Minh chứng thực tế (Prompt & Phản hồi của AI)

```markdown
### Lượt Chat: Triển khai giải mã AES an toàn và kiểm thử lỗi

**User Prompt:**
> [Nội dung Prompt gửi AI ở trên]

**AI Response:**
Chào bạn! Với vai trò là Application Security Engineer, tôi đã thiết kế và triển khai lớp giải mã mật khẩu `SecurityDecryptor` cùng lớp kiểm thử JUnit 5 đảm bảo an toàn thông tin tối đa cho dự án.

#### 1. Định nghĩa ngoại lệ bảo mật DecryptionException
```java
public class DecryptionException extends Exception {
    public DecryptionException(String message) {
        super(message);
    }
    public DecryptionException(String message, Throwable cause) {
        super(message, cause);
    }
}
```

#### 2. Lớp SecurityDecryptor hoàn chỉnh
```java
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.spec.SecretKeySpec;
import lombok.extern.slf4j.Slf4j;

@Slf4j
public class SecurityDecryptor {

    private static final String ALGORITHM = "AES";

    public String decrypt(String encryptedPassword, String secretKey) throws DecryptionException {
        // Kiểm tra dữ liệu biên
        if (encryptedPassword == null || encryptedPassword.trim().isEmpty()) {
            log.error("Giải mã thất bại: Chuỗi mật khẩu mã hóa bị trống hoặc null");
            throw new DecryptionException("Mật khẩu mã hóa đầu vào không hợp lệ");
        }
        if (secretKey == null || secretKey.trim().isEmpty()) {
            log.error("Giải mã thất bại: Khóa secretKey bị trống hoặc null");
            throw new DecryptionException("Khóa bảo mật đầu vào không hợp lệ");
        }

        try {
            // Chuẩn hóa khóa giải mã AES (Yêu cầu độ dài khóa phù hợp như 128-bit/16 bytes)
            byte[] keyBytes = secretKey.getBytes(StandardCharsets.UTF_8);
            if (keyBytes.length != 16 && keyBytes.length != 24 && keyBytes.length != 32) {
                log.error("Giải mã thất bại: Độ dài khóa bảo mật không đạt chuẩn AES");
                throw new DecryptionException("Khóa giải mã không hợp lệ");
            }

            SecretKeySpec secretKeySpec = new SecretKeySpec(keyBytes, ALGORITHM);
            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, secretKeySpec);

            // Giải mã Base64 trước khi thực hiện giải mã AES
            byte[] decodedBytes = Base64.getDecoder().decode(encryptedPassword);
            byte[] decryptedBytes = cipher.doFinal(decodedBytes);

            return new String(decryptedBytes, StandardCharsets.UTF_8);

        } catch (IllegalArgumentException e) {
            // Lỗi xảy ra khi Base64 decode thất bại do chuỗi hỏng định dạng
            log.error("Giải mã thất bại: Chuỗi đầu vào không đúng định dạng Base64");
            throw new DecryptionException("Dữ liệu giải mã bị lỗi định dạng", e);
        } catch (NoSuchAlgorithmException | NoSuchPaddingException e) {
            log.error("Giải mã thất bại: Lỗi cấu hình thuật toán mật mã hệ thống");
            throw new DecryptionException("Lỗi cấu hình bảo mật hệ thống", e);
        } catch (InvalidKeyException e) {
            // Lỗi khóa sai định dạng (ví dụ bị hỏng cấu trúc khóa)
            log.error("Giải mã thất bại: Khóa giải mã không đúng định dạng hoặc bị lỗi");
            throw new DecryptionException("Quá trình giải mã thất bại", e);
        } catch (BadPaddingException | IllegalBlockSizeException e) {
            // Sai khóa giải mã dẫn đến Padding lỗi
            log.error("Giải mã thất bại: Sai khóa giải mã (Khớp padding không hợp lệ)");
            throw new DecryptionException("Quá trình giải mã thất bại", e);
        }
    }
}
```

#### 3. Lớp JUnit 5 Test Class kiểm thử bảo mật
```java
import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

public class SecurityDecryptorTest {

    private SecurityDecryptor decryptor;
    private final String correctKey = "1234567890123456"; // 16 bytes key
    private final String wrongKey =   "6543210987654321"; // 16 bytes key
    private String encryptedData;

    @BeforeEach
    public void setUp() throws Exception {
        decryptor = new SecurityDecryptor();

        // Chuẩn bị dữ liệu mã hóa AES thực tế bằng correctKey
        String originalPassword = "mySuperSecretPassword123";
        SecretKeySpec keySpec = new SecretKeySpec(correctKey.getBytes(StandardCharsets.UTF_8), "AES");
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);
        byte[] encryptedBytes = cipher.doFinal(originalPassword.getBytes(StandardCharsets.UTF_8));
        encryptedData = Base64.getEncoder().encodeToString(encryptedBytes);
    }

    // Kiểm thử giải mã thành công với khóa đúng
    @Test
    public void testDecrypt_Success() throws DecryptionException {
        String decrypted = decryptor.decrypt(encryptedData, correctKey);
        assertEquals("mySuperSecretPassword123", decrypted);
    }

    // Kiểm thử giải mã thất bại khi truyền sai khóa (Ném ra DecryptionException)
    @Test
    public void testDecrypt_FailedDueToWrongKey() {
        assertThrows(DecryptionException.class, () -> {
            decryptor.decrypt(encryptedData, wrongKey);
        }, "Ngoại lệ DecryptionException phải được ném ra khi truyền sai khóa");
    }

    // Kiểm thử giải mã thất bại khi dữ liệu đầu vào bị null
    @Test
    public void testDecrypt_FailedDueToNullInput() {
        assertThrows(DecryptionException.class, () -> {
            decryptor.decrypt(null, correctKey);
        });
    }
}
```
```
