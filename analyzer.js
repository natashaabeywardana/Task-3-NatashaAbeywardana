// project3_phishing_analyzer.js
const readline = require("readline");

const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
});

console.log("====================================");
console.log("   PHISHING AWARENESS ANALYZER");
console.log("====================================");

// Sample phishing emails for analysis
const sampleEmails = [
    {
        id: 1,
        from: "CEO Sarah Johnson <sarah.j@secure-exec.com>",
        to: "all-employees@company.com",
        subject: "URGENT: New Policy Implementation",
        body: `Dear Team,

This is an URGENT message from the CEO. We are implementing a new security policy effective immediately.

Please click the link below to verify your credentials:
https://company-secure-portal.verify-now.com

This must be completed within 2 hours or your account will be locked.

Do not share this with anyone.

Regards,
Sarah Johnson
CEO`
    },
    {
        id: 2,
        from: "IT Support Desk <support@it-helpdesk24.com>",
        to: "user@company.com",
        subject: "Your password expires today!",
        body: `Dear User,

Your corporate password expires in 24 hours. To avoid service interruption, please reset your password immediately.

Click here to reset: https://password-reset.company-secure.net

If you do not reset within 24 hours, your access will be suspended.

Thank you,
IT Support Team`
    },
    {
        id: 3,
        from: "LinkedIn Notifications <notifications@linkedin-secure.com>",
        to: "user@company.com",
        subject: "Someone viewed your profile!",
        body: `Hi there,

3 people viewed your profile in the last 24 hours!

See who viewed your profile:
https://linkedin.secure-viewer.com/profile/views

Don't miss out on new opportunities!

Regards,
LinkedIn Team`
    },
    {
        id: 4,
        from: "Finance Department <finance@company.com>",
        to: "accounting@company.com",
        subject: "Invoice #INV-2026-0042 - Payment Required",
        body: `Dear Accounting Team,

Please find attached Invoice #INV-2026-0042 for immediate payment.

Amount: $47,892.50
Due Date: July 15, 2026

Please confirm receipt and process payment to the attached bank account details.

Regards,
Robert Chen
Finance Department`
    },
    {
        id: 5,
        from: "Google Security <no-reply@google.com>",
        to: "user@gmail.com",
        subject: "Suspicious sign-in attempt detected",
        body: `Dear Google User,

We detected a suspicious sign-in attempt to your account from an unrecognized device.

Location: Moscow, Russia
Device: Unknown
Time: 2:30 AM

If this was you, no action is required.

If this was NOT you, please secure your account immediately:
https://accounts.google.com.secure-login.com/verify

Thank you,
The Google Security Team`
    }
];

function analyzeEmail(email) {
    const redFlags = [];
    const riskScore = { high: 0, medium: 0, low: 0 };
    
    console.log("\n" + "=".repeat(60));
    console.log(`📧 ANALYZING EMAIL #${email.id}`);
    console.log("=".repeat(60));
    console.log(`From:    ${email.from}`);
    console.log(`To:      ${email.to}`);
    console.log(`Subject: ${email.subject}`);
    console.log("\n--- Body ---");
    console.log(email.body);
    console.log("-".repeat(60));
    console.log("\n🔍 RED FLAG ANALYSIS");
    console.log("-".repeat(40));
    
    // 1. Check sender domain mismatch
    const displayName = email.from.split("<")[0]?.trim() || "";
    const emailMatch = email.from.match(/<([^>]+)>/);
    const senderEmail = emailMatch ? emailMatch[1] : "";
    const senderDomain = senderEmail.split("@")[1] || "";
    
    // Check for common suspicious domains
    const suspiciousDomains = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com", 
                              "secure-exec.com", "it-helpdesk24.com", "linkedin-secure.com",
                              "google.com", "secure-login.com", "verify-now.com"];
    
    if (senderDomain && suspiciousDomains.some(d => senderDomain.includes(d))) {
        // But some are legitimate like gmail.com, so need context
        if (senderDomain !== "gmail.com" && senderDomain !== "yahoo.com" && 
            senderDomain !== "hotmail.com" && senderDomain !== "outlook.com") {
            redFlags.push({
                type: "⚠️  Sender Domain",
                detail: `Domain "${senderDomain}" appears suspicious or unfamiliar`,
                severity: "high"
            });
            riskScore.high++;
        }
    }
    
    // 2. Check for urgency keywords
    const urgencyWords = ["urgent", "immediately", "asap", "act now", "within 24 hours", 
                         "2 hours", "today", "soon", "before", "deadline", "expires"];
    const foundUrgency = urgencyWords.filter(word => 
        email.body.toLowerCase().includes(word) || email.subject.toLowerCase().includes(word)
    );
    if (foundUrgency.length > 0) {
        redFlags.push({
            type: "🚨 Urgency Trigger",
            detail: `Uses urgency to pressure action: "${foundUrgency.slice(0, 3).join('", "')}"`,
            severity: "high"
        });
        riskScore.high++;
    }
    
    // 3. Check for links
    const urlRegex = /https?:\/\/[^\s]+/g;
    const links = email.body.match(urlRegex) || [];
    
    if (links.length > 0) {
        // Check for suspicious links
        const suspiciousLinkPatterns = ["verify", "secure", "login", "confirm", "reset", 
                                       "update", "validate", "authenticate"];
        const suspiciousLinks = links.filter(link => 
            suspiciousLinkPatterns.some(pattern => link.toLowerCase().includes(pattern))
        );
        
        if (suspiciousLinks.length > 0) {
            redFlags.push({
                type: "🔗 Suspicious Links",
                detail: `Contains ${suspiciousLinks.length} link(s) with suspicious keywords: ${suspiciousLinks.join(' ')}`,
                severity: "high"
            });
            riskScore.high++;
        }
    }
    
    // 4. Check for threats/consequences
    const threatWords = ["locked", "suspended", "terminated", "delete", "cancel", 
                        "block", "close", "disabled", "penalty", "fine", "legal"];
    const foundThreats = threatWords.filter(word => 
        email.body.toLowerCase().includes(word)
    );
    if (foundThreats.length > 0) {
        redFlags.push({
            type: "⚠️  Threat/Consequence",
            detail: `Threatens negative consequences: "${foundThreats.slice(0, 3).join('", "')}"`,
            severity: "medium"
        });
        riskScore.medium++;
    }
    
    // 5. Check for requests for sensitive information
    const sensitivePatterns = ["verify your credentials", "reset your password", 
                              "confirm your identity", "bank account", "credit card",
                              "social security", "ssn", "mfa code", "2fa", 
                              "authentication code", "personal information"];
    const foundSensitive = sensitivePatterns.filter(pattern => 
        email.body.toLowerCase().includes(pattern)
    );
    if (foundSensitive.length > 0) {
        redFlags.push({
            type: "🔐 Sensitive Info Request",
            detail: `Requests sensitive information or credentials`,
            severity: "high"
        });
        riskScore.high++;
    }
    
    // 6. Check for secrecy requests
    const secrecyWords = ["do not share", "confidential", "private", "keep this between", 
                         "don't tell anyone", "for your eyes only", "strictly"];
    const foundSecrecy = secrecyWords.filter(word => 
        email.body.toLowerCase().includes(word)
    );
    if (foundSecrecy.length > 0) {
        redFlags.push({
            type: "🤫 Secrecy Request",
            detail: "Asks to keep information confidential or not share with others",
            severity: "high"
        });
        riskScore.high++;
    }
    
    // 7. Check for generic greetings
    const genericGreetings = ["dear user", "hello", "hi there", "dear customer", 
                             "dear valued customer", "to whom it may concern"];
    if (genericGreetings.some(g => email.body.toLowerCase().includes(g))) {
        redFlags.push({
            type: "👤 Generic Greeting",
            detail: "Uses generic greeting instead of personal name",
            severity: "low"
        });
        riskScore.low++;
    }
    
    // 8. Check for grammar/spelling issues
    const grammarIssues = ["security policy effective immediately", "please click the link below"];
    // This is a simplified check
    if (email.body.includes("security policy effective immediately")) {
        redFlags.push({
            type: "📝 Grammar/Style Issues",
            detail: "Contains awkward phrasing or errors common in phishing",
            severity: "low"
        });
        riskScore.low++;
    }
    
    // 9. Check for unusual request (wire transfer, etc.)
    const unusualRequests = ["wire transfer", "payment", "invoice", "bank details", 
                            "money", "funds", "pay", "purchase"];
    if (unusualRequests.some(r => email.body.toLowerCase().includes(r))) {
        redFlags.push({
            type: "💰 Unusual Financial Request",
            detail: "Contains requests for payments or financial information",
            severity: "high"
        });
        riskScore.high++;
    }
    
    // 10. Check for fake forwarded chains
    if (email.body.includes("FW:") || email.body.includes("Fwd:") || 
        email.body.includes("-----Original Message-----")) {
        redFlags.push({
            type: "🔄 Fake Forwarded Chain",
            detail: "Includes fabricated email chain to appear legitimate",
            severity: "medium"
        });
        riskScore.medium++;
    }
    
    // Display results
    if (redFlags.length === 0) {
        console.log("✅ No obvious red flags detected. Exercise normal caution.");
    } else {
        console.log(`\n🚩 Found ${redFlags.length} red flags:`);
        redFlags.forEach((flag, index) => {
            console.log(`   ${index+1}. ${flag.type}:`);
            console.log(`      ${flag.detail}`);
            console.log(`      Severity: ${flag.severity.toUpperCase()}`);
        });
    }
    
    // Calculate overall risk
    let totalRisk = riskScore.high * 3 + riskScore.medium * 2 + riskScore.low * 1;
    let maxRisk = 30; // Maximum possible
    
    let riskLevel, action;
    if (totalRisk >= 8) {
        riskLevel = "🔴 HIGH RISK";
        action = "🚨 DO NOT CLICK. Report to security team immediately.";
    } else if (totalRisk >= 4) {
        riskLevel = "🟡 MEDIUM RISK";
        action = "⚠️  Exercise caution. Verify through alternate channel.";
    } else {
        riskLevel = "🟢 LOW RISK";
        action = "✅ Proceed with normal caution. Verify if uncertain.";
    }
    
    console.log(`\n📊 RISK ASSESSMENT`);
    console.log(`   Score: ${totalRisk}/30`);
    console.log(`   Level: ${riskLevel}`);
    console.log(`   Action: ${action}`);
    console.log("\n" + "=".repeat(60));
    
    return { redFlags, riskScore, riskLevel, action };
}

function showMenu() {
    console.log("\n--- Phishing Email Analyzer ---");
    console.log("1. Analyze a sample email");
    console.log("2. Enter your own email to analyze");
    console.log("3. Show phishing tips & red flags guide");
    console.log("4. Exit");
    console.log("------------------------------");
    
    rl.question("Choose an option (1-4): ", (choice) => {
        switch(choice.trim()) {
            case "1":
                analyzeSample();
                break;
            case "2":
                analyzeCustom();
                break;
            case "3":
                showPhishingGuide();
                break;
            case "4":
                console.log("\nThank you for using Phishing Awareness Analyzer!");
                console.log("Stay vigilant! 🔒");
                rl.close();
                break;
            default:
                console.log("❌ Invalid choice. Please try again.");
                showMenu();
        }
    });
}

function analyzeSample() {
    console.log("\n📋 Sample Emails:");
    sampleEmails.forEach(email => {
        console.log(`   ${email.id}. From: ${email.from.split('<')[0].trim()}`);
        console.log(`      Subject: ${email.subject}`);
        console.log(`      Preview: ${email.body.slice(0, 60)}...`);
        console.log();
    });
    
    rl.question("Select email number to analyze (1-5): ", (num) => {
        const id = parseInt(num);
        const email = sampleEmails.find(e => e.id === id);
        if (email) {
            analyzeEmail(email);
        } else {
            console.log("❌ Invalid selection.");
        }
        showMenu();
    });
}

function analyzeCustom() {
    console.log("\n📝 Enter your email details:");
    
    rl.question("From (e.g., sender@domain.com): ", (from) => {
        rl.question("Subject: ", (subject) => {
            rl.question("Body text: ", (body) => {
                const email = {
                    id: 999,
                    from: from,
                    to: "user@company.com",
                    subject: subject,
                    body: body
                };
                analyzeEmail(email);
                showMenu();
            });
        });
    });
}

function showPhishingGuide() {
    console.log("\n" + "=".repeat(60));
    console.log("📚 PHISHING RED FLAGS - REFERENCE GUIDE");
    console.log("=".repeat(60));
    console.log(`
🔴 HIGH SEVERITY RED FLAGS:
   1. Urgency/Pressure: "Act now!", "Within 24 hours", "Immediate action required"
   2. Secrecy Requests: "Do not share", "Confidential", "Don't tell anyone"
   3. Suspicious Links: URLs that don't match the legitimate domain
   4. Sensitive Info Requests: Asking for passwords, MFA codes, bank details
   5. Financial Requests: Unexpected wire transfers, invoice changes
   6. Sender Domain Mismatch: Display name vs. actual email domain

🟡 MEDIUM SEVERITY RED FLAGS:
   1. Threats/Consequences: Account will be locked, legal action
   2. Fake Forwarded Chains: FW: threads you weren't part of
   3. Mismatched Reply-To: Reply goes to different email

🟢 LOW SEVERITY RED FLAGS:
   1. Generic Greetings: "Dear User", "Hello Customer"
   2. Grammar/Spelling Issues: Awkward phrasing, typos
   3. Unusual Sender: Unexpected email from unknown source

💡 GOLDEN RULE: Pause, Verify, Report!
   - Pause: Don't react immediately to pressure
   - Verify: Contact the sender through a known channel
   - Report: Use your organization's reporting system
`);
    console.log("=".repeat(60));
    showMenu();
}

// Start the program
console.log("\n🔒 A phishing email is a fraudulent attempt to obtain");
console.log("sensitive information by disguising as a trustworthy entity.");
console.log("This tool helps you identify common red flags in emails.\n");

showMenu();