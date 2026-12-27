package com.brightsist.auth.controllers;

import com.brightsist.auth.models.User;
import com.brightsist.auth.services.SecondStep;
import com.brightsist.auth.services.Settings;
import com.brightsist.auth.services.SocialProviders;
import com.mongodb.client.model.IndexOptions;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Validator;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.bson.Document;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.util.HtmlUtils;

/**
 * Sign up and sign in with Google, Facebook or GitHub.
 * The app invents a secret verifier and sends only its hash to /start. After the provider is done, the browser is
 * sent back with a one time ticket: to the web app, or to the app waiting on the same device. /finish needs both.
 */
@RestController
@RequestMapping("/api/v1/auth/social")
public class SocialLoginController {
    public record Finish(String verifier, String ticket, Map<String, String> details) {}

    private static final String COLLECTION = "social_flows";
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String LOGO = logo();
    private final MongoTemplate mongo;
    private final Settings settings;
    private final SocialProviders providers;
    private final SecondStep secondStep;
    private final AuthController accounts;
    private final Validator validator;
    private final CorsConfiguration origins = new CorsConfiguration();

    public SocialLoginController(MongoTemplate mongo, Settings settings, SocialProviders providers, SecondStep secondStep,
                                 AuthController accounts, Validator validator,
                                 @Value("${app.allowed-origins:http://localhost:*}") List<String> allowed) {
        this.mongo = mongo; this.settings = settings; this.providers = providers; this.secondStep = secondStep;
        this.accounts = accounts; this.validator = validator;
        origins.setAllowedOriginPatterns(allowed);
        mongo.getCollection(COLLECTION).createIndex(new Document("expiresAt", 1), new IndexOptions().expireAfter(0L, TimeUnit.SECONDS));
    }

    private boolean available(String p) {
        return providers.configured(p) && settings.on("social." + p + ".enabled");
    }

    @GetMapping("/providers")
    public List<String> list() {
        return SocialProviders.ALL.stream().filter(this::available).toList();
    }

    @GetMapping("/{provider}/start")
    public ResponseEntity<Void> start(@PathVariable String provider, @RequestParam String challenge,
                                      @RequestParam String returnTo) {
        if (!SocialProviders.ALL.contains(provider) || !available(provider)) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "That sign-in option is not available");
        if (!challenge.matches("[a-f0-9]{64}")) throw bad("Invalid challenge");
        if (!allowedReturn(returnTo)) throw bad("That return address is not allowed");
        String state = random();
        Document d = new Document("_id", state).append("provider", provider).append("challenge", challenge)
                .append("returnTo", returnTo).append("expiresAt", Date.from(Instant.now().plusSeconds(600)));
        mongo.insert(d, COLLECTION);
        return ResponseEntity.status(302).location(URI.create(providers.authorizeUrl(provider, state))).build();
    }

    private boolean allowedReturn(String url) {
        try {
            URI u = URI.create(url);
            if (u.getQuery() != null || u.getFragment() != null || u.getRawUserInfo() != null) return false;
            // The installed app listens on the person's own device, on a port it picks, so nobody else can receive this.
            if ("http".equals(u.getScheme()) && "127.0.0.1".equals(u.getHost()) && u.getPort() > 0 && "/social".equals(u.getPath())) return true;
            return origins.checkOrigin(u.getScheme() + "://" + u.getRawAuthority()) != null;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    @GetMapping(value = "/{provider}/callback", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> callback(@PathVariable String provider, @RequestParam(required = false) String code,
                                           @RequestParam(required = false) String state) {
        Document flow = state == null ? null : mongo.findOne(Query.query(Criteria.where("_id").is(state)
                .and("provider").is(provider).and("profileId").exists(false).and("expiresAt").gt(new Date())), Document.class, COLLECTION);
        if (flow == null) return notice("That sign-in was cancelled or has expired. Go back to BrightSist and try again.");
        if (code == null) return failed(flow, "That sign-in was cancelled. Nothing was changed.");
        SocialProviders.Profile p;
        try {
            p = providers.fetch(provider, code);
        } catch (ResponseStatusException e) {
            return failed(flow, String.valueOf(e.getReason()));
        }
        if (p.id() == null || p.email() == null) return failed(flow, "That account did not share an email address with us. Use another way to sign in.");
        String returnTo = flow.getString("returnTo");
        String secret = random();
        mongo.updateFirst(Query.query(Criteria.where("_id").is(state)),
                new Update().set("profileId", provider + ":" + p.id()).set("email", p.email().toLowerCase(Locale.ROOT))
                        .set("emailVerified", p.emailVerified()).set("firstName", p.firstName()).set("lastName", p.lastName())
                        .set("secret", hash(secret)).set("tries", 0), COLLECTION);
        return ResponseEntity.status(303).location(URI.create(returnTo + "?bf_ticket=" + secret)).build();
    }

    @PostMapping("/finish")
    public Map<String, Object> finish(@RequestBody Finish req, HttpServletRequest http) {
        if (req.verifier() == null || req.ticket() == null) throw bad("Start the sign-in again");
        Document flow = mongo.findAndModify(Query.query(Criteria.where("challenge").is(hash(req.verifier()))
                        .and("profileId").exists(true).and("tries").lt(12).and("expiresAt").gt(new Date())),
                new Update().inc("tries", 1), Document.class, COLLECTION);
        if (flow == null) throw bad("That sign-in has expired. Start again");
        if (!MessageDigest.isEqual(hash(req.ticket()).getBytes(StandardCharsets.UTF_8), flow.getString("secret").getBytes(StandardCharsets.UTF_8))) {
            throw bad("That sign-in could not be confirmed. Start again");
        }
        String link = flow.getString("profileId"), email = flow.getString("email");
        boolean verified = flow.getBoolean("emailVerified", false);
        User u = mongo.findOne(Query.query(Criteria.where("socialIds").is(link)), User.class);
        if (u == null) {
            User sameEmail = mongo.findOne(Query.query(Criteria.where("email").is(email)), User.class);
            if (sameEmail != null) {
                // Joining by email is only safe when both sides have proved they own the address.
                if (!verified || !sameEmail.emailVerified) throw new ResponseStatusException(HttpStatus.CONFLICT,
                        "That email already has a BrightSist account. Sign in with your password, verify your email under Security, then try again");
                mongo.updateFirst(Query.query(Criteria.where("_id").is(sameEmail.id)), new Update().addToSet("socialIds", link), User.class);
                u = sameEmail;
            } else {
                if (req.details() == null) {
                    Map<String, String> known = new java.util.LinkedHashMap<>();
                    known.put("email", email);
                    known.put("firstName", flow.getString("firstName"));
                    known.put("lastName", flow.getString("lastName"));
                    return Map.of("signup", known);
                }
                Map<String, String> f = req.details();
                AuthController.Register r = new AuthController.Register(f.get("firstName"), f.get("middleName"), f.get("lastName"),
                        email, f.get("phone"), random(), f.get("country"), f.get("address1"), f.get("address2"),
                        f.get("city"), f.get("region"), f.get("postalCode"), f.get("dateOfBirth"));
                var problems = validator.validate(r);
                if (!problems.isEmpty()) {
                    var first = problems.iterator().next();
                    throw bad(first.getPropertyPath() + " " + first.getMessage());
                }
                Map<String, Object> created = accounts.register(r, verified);
                mongo.updateFirst(Query.query(Criteria.where("email").is(email)),
                        new Update().addToSet("socialIds", link).set("emailVerified", verified), User.class);
                mongo.remove(Query.query(Criteria.where("_id").is(flow.get("_id"))), COLLECTION);
                return created;
            }
        }
        AuthController.requireActive(u);
        // Social sign-in asks for no code, except from staff: the authenticator app code if they use it, otherwise a code sent by email.
        // Someone with an authenticator app who has no device at hand can ask for a code by email instead (details.method is otp).
        if (SecondStep.staff(u.role) && secondStep.required(u)) {
            secondStep.check(u, req.details() == null ? null : req.details().get("code"), SecondStep.chosen(req.details()));
        }
        if (mongo.remove(Query.query(Criteria.where("_id").is(flow.get("_id"))), COLLECTION).getDeletedCount() != 1) throw bad("Start the sign-in again");
        secondStep.signedIn(u, http.getHeader("User-Agent"), http.getRemoteAddr());
        return accounts.session(u);
    }

    /** Something went wrong after the provider answered: back to the app with the reason. */
    private static ResponseEntity<String> failed(Document flow, String message) {
        String returnTo = flow.getString("returnTo");
        return ResponseEntity.status(303).location(URI.create(returnTo + "?bf_error=" + URLEncoder.encode(message, StandardCharsets.UTF_8))).build();
    }

    private static ResponseEntity<String> notice(String text) {
        return page("<p>" + HtmlUtils.htmlEscape(text) + "</p>");
    }

    private static ResponseEntity<String> page(String body) {
        return ResponseEntity.ok().header("Cache-Control", "no-store").contentType(MediaType.TEXT_HTML)
                .body("<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>BrightSist</title>"
                        + "<style>body{margin:0;background:#F4F4F6;color:#101014;font:16px/1.55 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif}"
                        + "header{background:#101014;border-bottom:3px solid #FF5A36;padding:16px 24px}header img{display:block;height:34px}"
                        + "main{max-width:440px;margin:48px auto;padding:32px;background:#fff;border:1px solid #E4E4E8;border-radius:14px;text-align:center}"
                        + "p{margin:0 0 16px}</style>"
                        + "<header>" + (LOGO.isEmpty() ? "" : "<img src='" + LOGO + "' alt='BrightSist'>") + "</header><main>" + body + "</main></html>");
    }

    /** The logo picture the emails use, read once. */
    private static String logo() {
        try (var in = SocialLoginController.class.getResourceAsStream("/email-assets/brightsist-logo.png")) {
            return in == null ? "" : "data:image/png;base64," + Base64.getEncoder().encodeToString(in.readAllBytes());
        } catch (java.io.IOException e) {
            return "";
        }
    }

    private static String random() {
        byte[] b = new byte[24];
        RANDOM.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    public static String hash(String s) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static ResponseStatusException bad(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }
}
