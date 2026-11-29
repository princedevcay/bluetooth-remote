# Bluetooth Remote: Project brief

Phone app that controls basic things on my laptop over Bluetooth.

## The problem

**Constraint:** I cannot do simple things on my laptop (pause, volume, slides, lock) unless I walk back to it.

**Forces on the people served**

- Push: Getting up and walking to the laptop to pause, change volume or move a slide.
- Pull: Do it from the phone already in my hand.
- Anxiety: Someone else nearby taking control of the laptop; the connection dropping mid-use.
- Habit: Walking back to the laptop, or using a separate clicker for slides.

**Already working or existing:** Bluetooth built into the phone and the laptop; The laptop's own media, volume and lock shortcuts, which the companion can trigger; Desktop app experience from Pulp Screen and the PDF editor

## The bet

We believe a phone remote is quicker than walking back to the laptop, so we are betting a few weeks that this produces I control media, slides and lock from anywhere in the room. We will watch how often I use the remote instead of getting up (time saved).

**Outcomes**

- I no longer walk back to the laptop for pause, volume, slides or lock
- Only my own phone can control the laptop

## Paths considered and rejected

- **Pocket Console: Dark, flat and high contrast for dim rooms.**: You picked friendly and elevated, not a dark console look.
- **One Screen: Everything on a single screen, no tabs.**: Breaks down as soon as touchpad or more controls are added.

## Intent

- **Product:** Phone remote plus laptop companion
- **Primary user:** Caleb (own use)
- **Usage:** Quick commands while away from the laptop
- **Primary job:** Pause, volume, slides, lock without walking back
- **Platform:** Native phone app + laptop menu bar / tray program

## Product character

- Friendly: 85%
- Quick: 95%
- Minimal: 70%
- Technical: 30%

## Chosen direction: Friendly Remote

Soft cards, big blue buttons, one tab per mode.

Matches what you picked: friendly, raised cards and blue. Easy to hit the right button while walking around.

## Users & jobs

- **PG-015 Main job: quick one-tap commands**: Fire short commands quickly; no reading, searching or managing records.

## Project

- **PG-003 Personal tool first**: Built for my own phone and laptop. No store listing, accounts or onboarding for strangers in v1.
- **PG-004 Native phone app plus laptop companion**: A native phone app, and a small companion program on the laptop that receives and runs the commands.
- **PG-005 Phone platform**: Both
- **PG-006 Laptop platform**: Mac and Windows
- **PG-007 Controls in v1**: Everything

## Risks

- (high) A remote that runs commands on the laptop is an open door if pairing is weak; anyone nearby must be locked out. Elliot gate must cover this.
- (med) iPhone allows only Bluetooth Low Energy, and the Mac and Windows BLE stacks behave differently; connection reliability needs early testing on the real devices.
- (med) Touchpad and typing need accessibility permission on Mac (and input injection on Windows), which macOS asks for again after updates.
- (low) Wi-Fi backup opens a network port on the laptop, so it must only accept the paired phone.

