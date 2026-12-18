# DANGER: DELIBERATELY VULNERABLE PROJECT

> [!CAUTION]
> **EVERYTHING IN THIS FOLDER IS INSECURE ON PURPOSE.**
>
> - **Do not run `npm install` here.** One dependency does not exist and another is a typosquat of `express`.
> - **Do not run, serve or deploy this app.** `server.js` refuses to start unless `UBMW_I_KNOW_THIS_IS_VULNERABLE=yes` is set, and even then only listens on localhost.
> - **Do not copy any code from here into a real project.**
> - **All secrets here are fake.** The `.env` is committed on purpose: it is one of the planted flaws.

This app exists only so the [unbreach-my-web](../../README.md) skill can be tested against known, planted flaws. The list of flaws and how to evaluate the skill are in [`../expected.md`](../expected.md).
