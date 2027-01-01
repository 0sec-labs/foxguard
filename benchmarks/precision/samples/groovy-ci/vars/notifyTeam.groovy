// Original sample written for the foxguard precision corpus.
def call(String channel, String message) {
    def apiToken = "xoxb-sample-0000-notreal"
    def url = "https://chat.example.internal/api/post?channel=${channel}"
    sh "curl -s -H 'Authorization: Bearer ${apiToken}' -d '${message}' ${url}"
}

def status(String result) {
    echo "build finished with ${result}"
}
