// Auto-scroll component for output area
// This runs whenever the page is loaded/updated
(function() {
    let lastScrollHeight = 0;

    // Function to scroll output area to bottom - globally accessible
    window.scrollOutputToBottom = function() {
        // Use setTimeout to ensure DOM has updated before scrolling
        setTimeout(function() {
            const outputArea = document.getElementById('output-area');
            if (outputArea) {
                outputArea.scrollTop = outputArea.scrollHeight;
                lastScrollHeight = outputArea.scrollHeight;
            }
        }, 100);
    }

    // Wait for DOM to be ready
    function initAutoScroll() {
        const outputArea = document.getElementById('output-area');
        if (!outputArea) {
            // If element doesn't exist yet, try again shortly
            setTimeout(initAutoScroll, 100);
            return;
        }

        // Initial scroll
        window.scrollOutputToBottom();

        // Set up a MutationObserver to watch for content changes
        const observer = new MutationObserver(function(mutations) {
            // Use requestAnimationFrame to ensure rendering is complete
            requestAnimationFrame(function() {
                const outputArea = document.getElementById('output-area');
                if (outputArea && outputArea.scrollHeight !== lastScrollHeight) {
                    outputArea.scrollTop = outputArea.scrollHeight;
                    lastScrollHeight = outputArea.scrollHeight;
                }
            });
        });

        // Watch for changes to child elements and subtree
        observer.observe(outputArea, {
            childList: true,
            subtree: true,
            characterData: true
        });
    }

    // Start initialization when DOM is ready
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initAutoScroll);
    } else {
        initAutoScroll();
    }
})();
