import java.util.List;
import java.util.Map;
import javax.persistence.EntityManager;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;

class BookingRepository {
    private final JdbcTemplate jdbc;
    private final NamedParameterJdbcTemplate named;
    private final EntityManager em;

    BookingRepository(JdbcTemplate jdbc, NamedParameterJdbcTemplate named, EntityManager em) {
        this.jdbc = jdbc;
        this.named = named;
        this.em = em;
    }

    List<Map<String, Object>> byName(String name) {
        String sql = "SELECT * FROM users WHERE name LIKE '%" + name + "%'";
        return jdbc.queryForList(sql);
    }

    Object byPnr(String pnr, String lastName) {
        return jdbc.query("SELECT * FROM bookings WHERE pnr = '" + pnr + "' AND last_name = '" + lastName + "'", (rs, i) -> rs.getLong(1));
    }

    Object sorted(String agency, String sortColumn) {
        StringBuilder sql = new StringBuilder("SELECT id FROM bookings WHERE agency_code = ?");
        sql.append(" ORDER BY ").append(sortColumn == null ? "created_at" : sortColumn);
        return jdbc.query(sql.toString(), (rs, i) -> rs.getLong(1), agency);
    }

    Long count(String table) {
        return jdbc.queryForObject(String.format("SELECT COUNT(*) FROM %s", table), Long.class);
    }

    Map<String, Object> one(String id) {
        return jdbc.queryForMap("SELECT * FROM t WHERE id = '%s'".formatted(id));
    }

    Object rowSet(String where) {
        String sql = "SELECT * FROM t";
        sql += " WHERE " + where;
        return jdbc.queryForRowSet(sql);
    }

    int rename(String name, long id) {
        return jdbc.update("UPDATE t SET name = '" + name + "' WHERE id = " + id);
    }

    void purge(String table) {
        jdbc.execute("DELETE FROM " + table);
        jdbc.batchUpdate("DELETE FROM " + table + " WHERE id = ?", List.of());
    }

    Object namedQuery(String column) {
        return named.queryForList("SELECT " + column + " FROM t WHERE id = :id", Map.of("id", 1));
    }

    Object jpql(String name) {
        String q = "SELECT u FROM User u WHERE u.name = '" + name + "'";
        return em.createQuery(q).getResultList();
    }

    Object nativeSql(String name) {
        return em.createNativeQuery("SELECT * FROM users WHERE name = '" + name + "'").getResultList();
    }
}
