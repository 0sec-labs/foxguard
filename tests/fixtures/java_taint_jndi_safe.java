import java.util.Set;
import javax.naming.Context;
import javax.naming.NamingException;
import javax.servlet.http.HttpServletRequest;

class JndiSafe {
    private static final Set<String> ALLOWED = Set.of("jdbc/orders", "jdbc/users");

    // Constant name, request data unused.
    Object constantName(HttpServletRequest request, Context ctx) throws NamingException {
        return ctx.lookup("java:comp/env/jdbc/orders");
    }

    // Guard clause against a fixed allow-list.
    Object allowListGuardClause(HttpServletRequest request, Context ctx) throws NamingException {
        String name = request.getParameter("ds");
        if (!ALLOWED.contains(name)) {
            throw new IllegalArgumentException("unknown data source");
        }
        return ctx.lookup(name);
    }

    // The lookup sits in the branch the allow-list selects.
    Object allowListBranch(HttpServletRequest request, Context ctx) throws NamingException {
        String name = request.getParameter("ds");
        if (ALLOWED.contains(name)) {
            return ctx.lookup(name);
        }
        return null;
    }

    // Null check or allow-list, either one ends the method.
    Object nullOrNotAllowed(HttpServletRequest request, Context ctx) throws NamingException {
        String name = request.getParameter("ds");
        if (name == null || !ALLOWED.contains(name)) {
            return null;
        }
        return ctx.lookup(name);
    }

    // Inline allow-list.
    Object inlineAllowList(HttpServletRequest request, Context ctx) throws NamingException {
        String name = request.getParameter("ds");
        if (!java.util.Arrays.asList("jdbc/a", "jdbc/b").contains(name)) {
            throw new IllegalArgumentException();
        }
        return ctx.lookup(name);
    }

    // Constant prefix that pins the namespace.
    Object constantPrefix(HttpServletRequest request, Context ctx) throws NamingException {
        String name = request.getParameter("ds");
        if (!name.startsWith("java:comp/env/jdbc/")) {
            return null;
        }
        return ctx.lookup(name);
    }

    // Equality with a literal.
    Object literalEquality(HttpServletRequest request, Context ctx) throws NamingException {
        String name = request.getParameter("ds");
        if ("jdbc/orders".equals(name)) {
            return ctx.lookup(name);
        }
        return null;
    }
}
