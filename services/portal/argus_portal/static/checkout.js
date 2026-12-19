// Opens the Paddle checkout for the plan chosen on the page. No secret lives here: the client-side token, the price id and the discount id
// are public settings. The account id goes in custom_data so that the subscription (and the licence billing issues for it) is linked to
// this portal account. The licence itself is never created in the browser: it is signed on the vendor side after Paddle's webhook.
(function () {
  "use strict";
  var box = document.getElementById("checkout");
  var btn = document.getElementById("pay");
  var err = document.getElementById("pay-error");
  if (!box || !btn) return;
  var d = box.dataset;
  var ready = false, why = "";
  // The reason stays in the browser console for support; the customer sees one calm notice, only after pressing the button.
  function fail(reason) { if (reason) why = reason; if (window.console) console.error("Ravnir checkout: " + why); if (err) err.hidden = false; btn.disabled = false; }
  try {
    if (!window.Paddle) throw new Error("paddle.js did not load");
    if (d.env === "sandbox") window.Paddle.Environment.set("sandbox");
    window.Paddle.Initialize({ token: d.token });
    ready = true;
  } catch (e) { why = String(e && e.message || e); }
  btn.addEventListener("click", function () {
    if (!ready) { fail(); return; }
    btn.disabled = true;
    var qtyEl = document.getElementById("qty");
    var qty = 1;
    if (qtyEl) {
      qty = parseInt(qtyEl.value, 10);
      if (!(qty >= 1 && qty <= 10)) { qtyEl.focus(); btn.disabled = false; return; }
    }
    var opts = {
      items: [{ priceId: d.price, quantity: qty }],
      customer: { email: d.email },
      customData: { portal_account: d.account, argus_customer: d.company },
      settings: { displayMode: "overlay", successUrl: d.success, theme: "dark" }
    };
    if (d.discount) opts.discountId = d.discount;
    try { window.Paddle.Checkout.open(opts); } catch (e) { fail(String(e && e.message || e)); return; }
    btn.disabled = false;
  });
})();
