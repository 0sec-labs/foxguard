import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import javax.persistence.EntityManager;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;

class SafeBookingRepository {
    private static final String COLUMNS = "id, pnr, status";
    private static final int MAX_ROWS = 100;

    private final JdbcTemplate jdbc;
    private final NamedParameterJdbcTemplate named;
    private final EntityManager em;
    private final CommandExecutionService commandExecutionService;
    private final ExecutorService pool;

    SafeBookingRepository(JdbcTemplate jdbc, NamedParameterJdbcTemplate named, EntityManager em,
            CommandExecutionService commandExecutionService, ExecutorService pool) {
        this.jdbc = jdbc;
        this.named = named;
        this.em = em;
        this.commandExecutionService = commandExecutionService;
        this.pool = pool;
    }

    List<Map<String, Object>> byName(String name) {
        return jdbc.queryForList("SELECT * FROM users WHERE name LIKE ?", "%" + name + "%");
    }

    Object byPnr(String pnr) {
        String sql = "SELECT " + COLUMNS + " FROM bookings WHERE pnr = ?";
        return jdbc.query(sql, (rs, i) -> rs.getLong(1), pnr);
    }

    Object page(int limit, long offset, UUID tenant) {
        String sql = "SELECT id FROM bookings WHERE tenant = '" + tenant + "' LIMIT " + limit + " OFFSET " + offset;
        return jdbc.queryForList(sql);
    }

    Object capped() {
        StringBuilder sql = new StringBuilder("SELECT ").append(COLUMNS).append(" FROM bookings");
        sql.append(" LIMIT ").append(MAX_ROWS);
        return jdbc.query(sql.toString(), (rs, i) -> rs.getLong(1));
    }

    Object fromCaller(String sql) {
        return jdbc.queryForList(sql);
    }

    int rename(String name, long id) {
        return jdbc.update("UPDATE t SET name = ? WHERE id = ?", name, id);
    }

    Object namedQuery(String status) {
        return named.queryForList("SELECT id FROM t WHERE status = :status", Map.of("status", status));
    }

    Object jpql(String name) {
        return em.createQuery("SELECT u FROM User u WHERE u.name = :name").setParameter("name", name).getResultList();
    }

    Object notSql(String command) {
        pool.execute(() -> System.out.println("job-" + command));
        return commandExecutionService.execute(null, "ls " + command);
    }
}

class CommandExecutionService {
    Object execute(Object dir, String command) {
        return command;
    }
}
