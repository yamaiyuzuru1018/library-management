package demo;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.LocalDate;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import jakarta.servlet.http.HttpServletRequest;

import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@SpringBootApplication
@RestController
@RequestMapping("/api")
public class LibraryApplication {
    enum Role { ADMIN, LIBRARIAN, READER }
    record Identity(long id, String username, Role role) {
        boolean staff() { return role != Role.READER; }
    }
    record Credentials(String username, String password) {}
    record NewAccount(String username, String password, Role role) {}
    record RoleChange(Role role) {}
    record Category(String name) {}
    record Book(String code, String title, String author, long categoryId, int copies) {}
    record Borrow(long bookId, Long readerId) {}

    private final JdbcTemplate db;
    private final SecureRandom random = new SecureRandom();

    public LibraryApplication(JdbcTemplate db) { this.db = db; }
    public static void main(String[] args) { SpringApplication.run(LibraryApplication.class, args); }

    @Bean
    ApplicationRunner bootstrap() {
        return args -> {
            if (db.queryForObject("SELECT COUNT(*) FROM accounts", Long.class) != 0) return;
            String password = System.getenv("LIBRARY_ADMIN_PASSWORD");
            if (password != null && !password.isBlank()) addAccount(new NewAccount("admin", password, Role.ADMIN));
        };
    }

    @PostMapping("/login")
    Identity login(@RequestBody Credentials credentials, HttpServletRequest request) {
        if (credentials.password() == null || credentials.password().length() > 128) {
            throw error(HttpStatus.UNAUTHORIZED, "账号或密码错误");
        }
        String username = username(credentials.username());
        var rows = db.queryForList("SELECT id,username,role,password_hash FROM accounts WHERE username=?", username);
        if (rows.isEmpty() || !verify(credentials.password(), (String) rows.get(0).get("password_hash"))) {
            throw error(HttpStatus.UNAUTHORIZED, "账号或密码错误");
        }
        var old = request.getSession(false);
        if (old != null) old.invalidate();
        Identity user = identity(rows.get(0));
        request.getSession(true).setAttribute("account", user.id());
        return user;
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void logout(HttpServletRequest request) {
        var session = request.getSession(false);
        if (session != null) session.invalidate();
    }

    @GetMapping("/me")
    Identity me(HttpServletRequest request) { return user(request); }

    @GetMapping("/accounts")
    List<Map<String, Object>> accounts(HttpServletRequest request) {
        admin(request);
        return db.queryForList("SELECT id,username,role FROM accounts ORDER BY id");
    }

    @GetMapping("/readers")
    List<Map<String, Object>> readers(HttpServletRequest request) {
        staff(request);
        return db.queryForList("SELECT id,username FROM accounts WHERE role='READER' ORDER BY username");
    }

    @PostMapping("/accounts")
    @ResponseStatus(HttpStatus.CREATED)
    void register(@RequestBody NewAccount account, HttpServletRequest request) {
        admin(request);
        addAccount(account);
    }

    @PutMapping("/accounts/{id}/role")
    @Transactional
    public void assign(@PathVariable long id, @RequestBody RoleChange change, HttpServletRequest request) {
        Identity operator = admin(request);
        if (operator.id() == id) throw error(HttpStatus.CONFLICT, "不能修改当前登录账号的角色");
        if (change.role() == null) throw error(HttpStatus.BAD_REQUEST, "请选择角色");
        var rows = db.queryForList("SELECT id,username,role FROM accounts WHERE id=? FOR UPDATE", id);
        if (rows.isEmpty()) throw error(HttpStatus.NOT_FOUND, "账号不存在");
        if (identity(rows.get(0)).role() == Role.ADMIN) throw error(HttpStatus.CONFLICT, "管理员账号的角色不可修改");
        if (identity(rows.get(0)).role() == Role.READER && change.role() != Role.READER &&
                db.queryForObject("SELECT COUNT(*) FROM loans WHERE reader_id=? AND returned_on IS NULL", Long.class, id) > 0) {
            throw error(HttpStatus.CONFLICT, "请先归还该读者的未还图书");
        }
        db.update("UPDATE accounts SET role=? WHERE id=?", change.role().name(), id);
    }

    @GetMapping("/categories")
    List<Map<String, Object>> categories(HttpServletRequest request) {
        user(request);
        return db.queryForList("SELECT * FROM categories ORDER BY name");
    }

    @PostMapping("/categories")
    @ResponseStatus(HttpStatus.CREATED)
    void addCategory(@RequestBody Category category, HttpServletRequest request) {
        staff(request);
        db.update("INSERT INTO categories (name) VALUES (?)", text(category.name(), "分类名称", 120));
    }

    @PutMapping("/categories/{id}")
    void editCategory(@PathVariable long id, @RequestBody Category category, HttpServletRequest request) {
        staff(request);
        changed(db.update("UPDATE categories SET name=? WHERE id=?", text(category.name(), "分类名称", 120), id));
    }

    @DeleteMapping("/categories/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void removeCategory(@PathVariable long id, HttpServletRequest request) {
        staff(request);
        changed(db.update("DELETE FROM categories WHERE id=?", id));
    }

    @GetMapping("/books")
    List<Map<String, Object>> books(HttpServletRequest request) {
        user(request);
        return db.queryForList("""
            SELECT b.*,c.name AS category_name,b.copies-b.borrowed AS available FROM books b
            JOIN categories c ON b.category_id=c.id ORDER BY b.id DESC
            """);
    }

    @PostMapping("/books")
    @ResponseStatus(HttpStatus.CREATED)
    void addBook(@RequestBody Book book, HttpServletRequest request) {
        staff(request);
        validCopies(book.copies());
        db.update("INSERT INTO books (code,title,author,category_id,copies) VALUES (?,?,?,?,?)",
            text(book.code(), "图书编号", 40), text(book.title(), "书名", 150),
            text(book.author(), "作者", 120), book.categoryId(), book.copies());
    }

    @PutMapping("/books/{id}")
    void editBook(@PathVariable long id, @RequestBody Book book, HttpServletRequest request) {
        staff(request);
        validCopies(book.copies());
        int updated = db.update("UPDATE books SET code=?,title=?,author=?,category_id=?,copies=? WHERE id=? AND borrowed<=?",
            text(book.code(), "图书编号", 40), text(book.title(), "书名", 150),
            text(book.author(), "作者", 120), book.categoryId(), book.copies(), id, book.copies());
        if (updated == 0) {
            bookExists(id);
            throw error(HttpStatus.CONFLICT, "馆藏册数不能少于借出册数");
        }
    }

    @DeleteMapping("/books/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void removeBook(@PathVariable long id, HttpServletRequest request) {
        staff(request);
        changed(db.update("DELETE FROM books WHERE id=?", id));
    }

    @GetMapping("/loans")
    List<Map<String, Object>> loans(HttpServletRequest request) {
        Identity current = user(request);
        String sql = """
            SELECT l.*, a.username, b.title FROM loans l JOIN accounts a ON l.reader_id=a.id
            JOIN books b ON l.book_id=b.id
            """;
        return current.staff() ? db.queryForList(sql + " ORDER BY l.id DESC")
            : db.queryForList(sql + " WHERE l.reader_id=? ORDER BY l.id DESC", current.id());
    }

    @PostMapping("/loans")
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    public void borrow(@RequestBody Borrow input, HttpServletRequest request) {
        Identity current = user(request);
        if (!current.staff() && input.readerId() != null && input.readerId() != current.id()) forbidden();
        if (current.staff() && input.readerId() == null) throw error(HttpStatus.BAD_REQUEST, "请选择读者");
        long reader = current.staff() ? input.readerId() : current.id();
        var accounts = db.queryForList("SELECT role FROM accounts WHERE id=? FOR UPDATE", reader);
        if (accounts.isEmpty() || !Role.READER.name().equals(accounts.get(0).get("role"))) {
            throw error(HttpStatus.BAD_REQUEST, "请选择有效读者");
        }
        bookExists(input.bookId());
        if (db.queryForObject("SELECT COUNT(*) FROM loans WHERE reader_id=? AND book_id=? AND returned_on IS NULL",
                Long.class, reader, input.bookId()) > 0) throw error(HttpStatus.CONFLICT, "此书已有未归还的借阅记录");
        if (db.update("UPDATE books SET borrowed=borrowed+1 WHERE id=? AND copies>borrowed", input.bookId()) == 0) {
            throw error(HttpStatus.CONFLICT, "没有可借图书");
        }
        LocalDate today = LocalDate.now();
        db.update("INSERT INTO loans (reader_id,book_id,borrowed_on,due_on) VALUES (?,?,?,?)",
            reader, input.bookId(), today, today.plusDays(14));
    }

    @PostMapping("/loans/{id}/renew")
    @Transactional
    public void renew(@PathVariable long id, HttpServletRequest request) {
        Identity current = user(request);
        Map<String, Object> loan = lockedLoan(id);
        if (!current.staff() && ((Number) loan.get("reader_id")).longValue() != current.id()) forbidden();
        LocalDate due = ((java.sql.Date) loan.get("due_on")).toLocalDate();
        if (loan.get("returned_on") != null || Boolean.TRUE.equals(loan.get("renewed")) || due.isBefore(LocalDate.now())) {
            throw error(HttpStatus.CONFLICT, "仅未归还、未逾期且未续借的记录可续借一次");
        }
        db.update("UPDATE loans SET due_on=?, renewed=TRUE WHERE id=?", due.plusDays(7), id);
    }

    @PostMapping("/loans/{id}/return")
    @Transactional
    public void giveBack(@PathVariable long id, HttpServletRequest request) {
        staff(request);
        Map<String, Object> loan = lockedLoan(id);
        if (loan.get("returned_on") != null) throw error(HttpStatus.CONFLICT, "此书已归还");
        db.update("UPDATE loans SET returned_on=? WHERE id=?", LocalDate.now(), id);
        if (db.update("UPDATE books SET borrowed=borrowed-1 WHERE id=? AND borrowed>0", loan.get("book_id")) == 0) {
            throw error(HttpStatus.CONFLICT, "库存记录不一致");
        }
    }

    private Map<String, Object> lockedLoan(long id) {
        var rows = db.queryForList("SELECT * FROM loans WHERE id=? FOR UPDATE", id);
        if (rows.isEmpty()) throw error(HttpStatus.NOT_FOUND, "借阅记录不存在");
        return rows.get(0);
    }

    private Identity user(HttpServletRequest request) {
        var session = request.getSession(false);
        if (session == null || !(session.getAttribute("account") instanceof Long id)) {
            throw error(HttpStatus.UNAUTHORIZED, "请先登录");
        }
        var accounts = db.queryForList("SELECT id,username,role FROM accounts WHERE id=?", id);
        if (accounts.isEmpty()) throw error(HttpStatus.UNAUTHORIZED, "请重新登录");
        return identity(accounts.get(0));
    }

    private Identity identity(Map<String, Object> account) {
        return new Identity(((Number) account.get("id")).longValue(), (String) account.get("username"),
            Role.valueOf((String) account.get("role")));
    }

    private Identity staff(HttpServletRequest request) {
        Identity user = user(request);
        if (!user.staff()) forbidden();
        return user;
    }

    private Identity admin(HttpServletRequest request) {
        Identity user = user(request);
        if (user.role() != Role.ADMIN) forbidden();
        return user;
    }

    private void forbidden() { throw error(HttpStatus.FORBIDDEN, "当前角色无权执行此操作"); }

    private void addAccount(NewAccount account) {
        if (account.role() == null) throw error(HttpStatus.BAD_REQUEST, "请选择角色");
        if (account.password() == null || account.password().isBlank() || account.password().length() < 8 || account.password().length() > 128) {
            throw error(HttpStatus.BAD_REQUEST, "密码长度应在 8 到 128 个字符之间");
        }
        byte[] salt = new byte[16];
        random.nextBytes(salt);
        var base64 = Base64.getEncoder();
        String encoded = base64.encodeToString(salt) + ":" + base64.encodeToString(hash(account.password(), salt));
        db.update("INSERT INTO accounts (username,password_hash,role) VALUES (?,?,?)",
            username(account.username()), encoded, account.role().name());
    }

    private boolean verify(String password, String stored) {
        String[] parts = stored.split(":");
        var base64 = Base64.getDecoder();
        return MessageDigest.isEqual(hash(password, base64.decode(parts[0])), base64.decode(parts[1]));
    }

    private byte[] hash(String password, byte[] salt) {
        var spec = new PBEKeySpec(password.toCharArray(), salt, 600_000, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (java.security.GeneralSecurityException failure) {
            throw new IllegalStateException("Password hash failed", failure);
        } finally {
            spec.clearPassword();
        }
    }

    private String username(String value) {
        String name = text(value, "账号", 48).toLowerCase(Locale.ROOT);
        if (!name.matches("[a-z0-9_.-]+")) throw error(HttpStatus.BAD_REQUEST, "账号仅支持英文字母、数字、点、下划线和连字符");
        return name;
    }

    private String text(String value, String label, int max) {
        if (value == null || value.isBlank() || value.strip().length() > max) throw error(HttpStatus.BAD_REQUEST, label + "长度应在 1 到 " + max + " 之间");
        return value.strip();
    }

    private void validCopies(int copies) {
        if (copies < 0) throw error(HttpStatus.BAD_REQUEST, "馆藏册数不能为负");
    }

    private void bookExists(long id) {
        if (db.queryForList("SELECT id FROM books WHERE id=?", id).isEmpty()) changed(0);
    }

    private void changed(int count) {
        if (count == 0) throw error(HttpStatus.NOT_FOUND, "记录不存在");
    }

    private ResponseStatusException error(HttpStatus status, String reason) { return new ResponseStatusException(status, reason); }

    @ExceptionHandler(ResponseStatusException.class)
    ResponseEntity<Map<String, String>> problem(ResponseStatusException failure) {
        return ResponseEntity.status(failure.getStatusCode()).body(Map.of("error", failure.getReason()));
    }

    @ExceptionHandler(DataIntegrityViolationException.class)
    @ResponseStatus(HttpStatus.CONFLICT)
    Map<String, String> conflict() { return Map.of("error", "编号或名称重复，关联记录不存在，或该记录仍被引用"); }
}
