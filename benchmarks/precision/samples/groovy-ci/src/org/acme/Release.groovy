// Original sample written for the foxguard precision corpus.
package org.acme

class Release implements Serializable {
    def steps
    String version

    Release(steps, String version) {
        this.steps = steps
        this.version = version
    }

    void tag() {
        steps.sh "git tag v${version}"
    }

    def evaluateRule(String expression) {
        def shell = new GroovyShell()
        return shell.evaluate(expression)
    }

    def renderBanner() {
        def shell = new GroovyShell()
        return shell.evaluate("'release ' + 1")
    }

    String readToken() {
        return System.getenv('RELEASE_TOKEN')
    }
}
