# Starting Point Assessments: putting it online

This is your own copy of the system. Staff sign in with their own email and password. Nothing depends on Claude any more.

**You do this once. It takes about 45 minutes.** Do one step at a time. Each step says what you should see when it has worked.

## What you need
- The unzipped folder (the one this guide came in).
- A free GitHub account (github.com). This is where the files are stored.
- A Render account (render.com). This is the company that runs the website. It costs a few pounds a month because it needs a paid plan with a storage disk. Check the price on their pricing page before you sign up.
- 10 minutes to write down one long made-up code (the "setup key"). Example: three random words and four numbers. Keep it safe.

## Step 1: Put the files on GitHub
1. Sign in to GitHub. Choose **New repository**.
2. Name it `starting-point-assessments`. Choose **Private**. Choose **Create repository**.
3. Choose **uploading an existing file**.
4. Open the unzipped folder on your computer. Select everything inside it and drag it into the GitHub page. **Include the `public` folder.**
5. Choose **Commit changes**.

You should see `server.js`, `Dockerfile`, `render.yaml` and the `public` folder in the list.

## Step 2: Start it on Render
1. Sign in to Render. Choose **New**, then **Blueprint**.
2. Connect your GitHub account when asked. Pick the `starting-point-assessments` repository.
3. Render reads the file and shows a form. Where it asks for **SETUP_KEY**, type your long code from above.
4. Choose **Apply** (or **Deploy**). Render will ask you to confirm the paid plan. This plan is needed to keep your results safe when the site restarts.
5. Wait. The page will say **Live** when it is ready. This can take 5 to 10 minutes.

You should see a web address near the top that ends in `onrender.com`. Click it.

## Step 3: Create your Head of Department account
1. The first screen says **First-time setup**.
2. Type your setup key, your name, your work email and a password of 10 or more characters.
3. Choose **Create account**.

You should now see the assessments with the Learner, Tutor and Head of Department tabs.

## Step 4: Bring your existing results across
1. Add `/admin` to the end of your web address and press Enter.
2. Find **Restore or move data**. Choose the file `migration-from-claude.json` (it is in the `migration` folder).
3. Choose **Import**.
4. Go back to the main page. Open **Tutor**.

You should see the Orange Group (15 of 19 marked) and the Silver Group (8 of 10 marked).

## Step 5: Add your tutors
1. Open **Head of Department**. Create your dashboard password the first time. This is a second lock on your overview.
2. Under **Tutor access**, type each tutor's name and work email and choose **Add tutor**.
3. Send each tutor the web address and this message: "Open the link. Choose **First time here? Create your tutor account**. Use the work email I added."

A tutor can only create an account with an email you have added. If you remove a tutor from the list, they lose access straight away.

## Looking after it
- **Forgotten password (tutor):** go to `/admin`, type their email and a new password. Tell them, and ask them to change it.
- **Forgotten dashboard password:** `/admin`, **Clear dashboard password**, then set a new one.
- **Backups:** the system makes a copy every day and keeps 30. Render also takes its own daily copy of the disk. Once a month, go to `/admin` and choose **Download full backup**. Keep it somewhere safe, for example your OneDrive.
- **Marks save by themselves** a few seconds after you tap in the Quick marks grid. If you try to leave with unsaved marks the page warns you.

## What learners can and cannot do today
- Learners **do not sign in** to this version. They sit the assessment on paper, as a Teams assignment, or in Microsoft Forms. The tutor enters the marks, or imports the Forms results.
- Tutors can still hand a classroom device to one learner at a time.
- Letting learners sign in with their college Microsoft account is possible later. It needs your college IT team to register the website with Microsoft. I have not built or tested this.

## Learner data and your Data Protection Officer
The system stores learner names, group names and scores, and tutor names and emails. It does not store learner email addresses (the Forms import throws them away). The data sits on Render's disk in Frankfurt, in the EU.

You told me you would run this yourself without IT. I would still tell your college's Data Protection Officer before you load real learner names, because the college is responsible for where learner data is held. I cannot decide that for you. If they ask, the plain facts above are what they need.

## Things I have tested and things I have not
- **Tested:** sign-in, tutor and Head of Department permissions, creating groups, class lists, the Quick marks grid, saving and reloading, reports and CSV, the assessment builder, backups and restoring, and your existing data coming across correctly. 62 automatic checks pass.
- **Not tested:** the actual Render set-up (I cannot reach Render from where I work), Microsoft sign-in, and a whole department using it at the same time. Do the first group together with one tutor before you tell everyone.
