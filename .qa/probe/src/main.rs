mod before;
mod after;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
mod warmup;
use std::path::Path;

#[cfg(windows)]
fn remaining(until: std::time::Instant) -> std::io::Result<std::time::Duration> {
    until.checked_duration_since(std::time::Instant::now())
        .filter(|value| !value.is_zero())
        .ok_or(std::io::ErrorKind::TimedOut.into())
}

fn main() -> std::io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    #[cfg(windows)]
    if args[0]=="warmup" {return warmup::run(Path::new(&args[1]));}
    let measure=if args[0]=="before"{before::sample}else{after::sample};
    let result=measure(args[1].clone(),args[2].parse().unwrap(),args[3].clone(),Path::new(&args[4]))?;
    println!("{:.4}",result.as_secs_f64()*1000.);
    Ok(())
}
