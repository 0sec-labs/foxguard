import javax.servlet.http.HttpServletRequest;
import org.springframework.expression.EvaluationContext;
import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
import org.springframework.expression.spel.support.StandardEvaluationContext;

// Every method keeps SimpleEvaluationContext in view but it does NOT dominate
// the evaluation, so each one must still be reported.
class ExpressionLanguageUnsafeTwin {
    // One evaluation is restricted, the other is not.
    Object oneEvaluationUnrestricted(HttpServletRequest request) {
        ExpressionParser parser = new SpelExpressionParser();
        EvaluationContext simple = SimpleEvaluationContext.forReadOnlyDataBinding().build();
        Expression exp = parser.parseExpression(request.getParameter("expr"));
        exp.getValue(simple);
        return exp.getValue(new StandardEvaluationContext());
    }

    // The context variable is reassigned to a full context.
    Object contextReassigned(HttpServletRequest request) {
        ExpressionParser parser = new SpelExpressionParser();
        EvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();
        ctx = new StandardEvaluationContext();
        return parser.parseExpression(request.getParameter("expr")).getValue(ctx);
    }

    // The context is chosen at run time.
    Object contextChosenByTernary(HttpServletRequest request, boolean trusted) {
        ExpressionParser parser = new SpelExpressionParser();
        EvaluationContext ctx = trusted
            ? new StandardEvaluationContext()
            : SimpleEvaluationContext.forReadOnlyDataBinding().build();
        return parser.parseExpression(request.getParameter("expr")).getValue(ctx);
    }

    // The expression escapes; the caller decides how to evaluate it.
    Expression expressionEscapes(HttpServletRequest request) {
        ExpressionParser parser = new SpelExpressionParser();
        Expression exp = parser.parseExpression(request.getParameter("expr"));
        exp.getValue(SimpleEvaluationContext.forReadOnlyDataBinding().build());
        return exp;
    }

    // No context argument at all: the default context is a full one.
    Object noContext(HttpServletRequest request) {
        ExpressionParser parser = new SpelExpressionParser();
        Expression exp = parser.parseExpression(request.getParameter("expr"));
        return exp.getValue();
    }

    // The restricted context is only a root object argument, not the context.
    Object contextIsOnlyRoot(HttpServletRequest request) {
        ExpressionParser parser = new SpelExpressionParser();
        Object root = SimpleEvaluationContext.forReadOnlyDataBinding().build();
        return parser.parseExpression(request.getParameter("expr")).getValue(root);
    }
}
