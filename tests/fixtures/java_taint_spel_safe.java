import javax.el.ELContext;
import javax.el.ExpressionFactory;
import javax.servlet.http.HttpServletRequest;
import org.springframework.expression.EvaluationContext;
import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;

class ExpressionLanguageSafe {
    // A constant expression; request data is only the root object.
    Object constantExpression(HttpServletRequest request, ExpressionParser parser) {
        Expression exp = parser.parseExpression("name.length()");
        return exp.getValue(request.getParameter("name"));
    }

    // Parsed and evaluated in one chain with a SimpleEvaluationContext.
    Object chainedSimpleContext(HttpServletRequest request) {
        ExpressionParser parser = new SpelExpressionParser();
        return parser
            .parseExpression(request.getParameter("expr"))
            .getValue(SimpleEvaluationContext.forReadOnlyDataBinding().build());
    }

    // Held in a local whose every evaluation passes a context built from
    // SimpleEvaluationContext that is never reassigned.
    Object variableSimpleContext(HttpServletRequest request, Object root) {
        ExpressionParser parser = new SpelExpressionParser();
        EvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().withRootObject(root).build();
        Expression exp = parser.parseExpression(request.getParameter("expr"));
        Object first = exp.getValue(ctx);
        exp.setValue(ctx, "x");
        return first;
    }

    // The parameter type itself guarantees the restricted context.
    Object typedParameter(HttpServletRequest request, SimpleEvaluationContext ctx) {
        ExpressionParser parser = new SpelExpressionParser();
        Expression exp = parser.parseExpression(request.getParameter("expr"));
        return exp.getValue(ctx, String.class);
    }

    // A constant EL expression.
    Object constantEl(HttpServletRequest request, ELContext elContext) {
        ExpressionFactory factory = ExpressionFactory.newInstance();
        return factory.createValueExpression(elContext, "${user.name}", String.class).getValue(elContext);
    }
}
